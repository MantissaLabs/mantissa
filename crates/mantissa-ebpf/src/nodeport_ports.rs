//! Track unavailable ports in sparse pages. A reverse flow record keeps its bit
//! set through retirement, so the allocator can skip live and quarantined ports.

use core::{ffi::c_void, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_get_prandom_u32, bpf_loop, bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use super::nodeport_flow_events as events;
use super::nodeport_flow_keys::{
    PortDestination, PortPage, PortPageKey, TranslatedPort, FIRST_SOURCE_PORT, PAGE_COUNT,
    PORTS_PER_PAGE, REMOVING_PAGE, WORDS_PER_PAGE,
};

const KEY_EXISTS: i32 = -17;
const PAGE_PRESSURE: u16 = PORTS_PER_PAGE * 3 / 4;

static EMPTY_PAGE: PortPage = PortPage {
    lock: bpf_spin_lock { val: 0 },
    occupied_count: 0,
    full_words: 0,
    occupied: [0; WORDS_PER_PAGE],
};

#[btf_map]
static NODEPORT_PORT_PAGES: HashMap<PortPageKey, PortPage, 8192, { BPF_F_NO_PREALLOC as usize }> =
    HashMap::new();

#[btf_map]
static NODEPORT_PRESSURE: HashMap<PortDestination, u8, 1024, { BPF_F_NO_PREALLOC as usize }> =
    HashMap::new();

/// An unavailable range can be retried on another address. Map pressure applies to the node.
pub(crate) enum PortReservation {
    Reserved(u16),
    Unavailable,
    MapFailure,
}

/// Tell the search whether to move on, record contention, or stop on a map failure.
enum PageVisit {
    Reserved(u16),
    Full,
    Removing,
    MapUnavailable,
}

/// Keep the remaining search work bounded to one visit per page.
struct PortSearch<'a> {
    port: &'a TranslatedPort,
    start_page: u32,
    chosen_port: u16,
    removing: bool,
    map_unavailable: bool,
}

/// Try the client's port first, then inspect each page at most once. Once a
/// page has space, its summary leads directly to an available bit.
#[inline(never)]
pub(crate) fn reserve_port(port: &TranslatedPort, preferred: u16) -> PortReservation {
    if preferred >= FIRST_SOURCE_PORT {
        match reserve_preferred(port, preferred) {
            PageVisit::Reserved(number) => return PortReservation::Reserved(number),
            PageVisit::Full | PageVisit::Removing => {}
            PageVisit::MapUnavailable => {
                events::record(events::FLOW_MAP_INSERT_FAILURE);
                return PortReservation::MapFailure;
            }
        }
    }

    let mut search = PortSearch {
        port,
        start_page: unsafe { bpf_get_prandom_u32() } % PAGE_COUNT,
        chosen_port: 0,
        removing: false,
        map_unavailable: false,
    };

    unsafe {
        bpf_loop(
            PAGE_COUNT,
            visit_page as *mut c_void,
            (&raw mut search).cast(),
            0,
        );
    }

    if search.chosen_port != 0 {
        return PortReservation::Reserved(search.chosen_port);
    }

    if search.map_unavailable {
        events::record(events::FLOW_MAP_INSERT_FAILURE);
        return PortReservation::MapFailure;
    }

    let event = if search.removing {
        events::PORT_SEARCH_CONTENTION
    } else {
        events::PORT_RANGE_FULL
    };
    events::record(event);
    PortReservation::Unavailable
}

/// Reserve the exact port supplied by the kernel test fixture.
#[inline(never)]
pub(crate) fn reserve_exact(port: &TranslatedPort) -> bool {
    let number = u16::from_be(port.source_port);
    if number < FIRST_SOURCE_PORT {
        return false;
    }

    matches!(reserve_preferred(port, number), PageVisit::Reserved(_))
}

/// Select the page and slot for a source port that is inside the allowed range.
#[inline(always)]
fn reserve_preferred(port: &TranslatedPort, number: u16) -> PageVisit {
    let offset = number - FIRST_SOURCE_PORT;
    let key = page_key(port, u32::from(offset / PORTS_PER_PAGE));
    reserve_in_page(&key, Some(offset % PORTS_PER_PAGE))
}

/// Look for space in the next page, starting at a random page for each request.
unsafe extern "C" fn visit_page(offset: u32, context: *mut c_void) -> i64 {
    let search = &mut *context.cast::<PortSearch<'_>>();
    let page = (search.start_page + offset) % PAGE_COUNT;
    let key = page_key(search.port, page);

    match reserve_in_page(&key, None) {
        PageVisit::Reserved(number) => {
            search.chosen_port = number;
            1
        }
        PageVisit::Full => 0,
        PageVisit::Removing => {
            search.removing = true;
            0
        }
        PageVisit::MapUnavailable => {
            search.map_unavailable = true;
            1
        }
    }
}

/// Look up the page or create it on first use. A different CPU may remove an
/// empty page between lookup and lock acquisition, so check the removal marker.
#[inline(never)]
fn reserve_in_page(key: &PortPageKey, slot: Option<u16>) -> PageVisit {
    let page = if let Some(page) = NODEPORT_PORT_PAGES.get_ptr_mut(key) {
        page
    } else {
        match NODEPORT_PORT_PAGES.insert(key, &EMPTY_PAGE, BPF_NOEXIST as u64) {
            Ok(()) | Err(KEY_EXISTS) => {}
            Err(_) => return PageVisit::MapUnavailable,
        }
        let Some(page) = NODEPORT_PORT_PAGES.get_ptr_mut(key) else {
            return PageVisit::Removing;
        };
        page
    };

    let (result, occupied) = unsafe {
        let page_lock = addr_of_mut!((*page).lock);
        lock(page_lock);
        let result = reserve_bit(page, slot);
        let occupied = (*page).occupied_count;
        unlock(page_lock);
        (result, occupied)
    };

    // A busy page is a hint. Userspace measures the whole destination before
    // choosing another address, so an uneven spread of ports cannot force growth.
    if (PAGE_PRESSURE..=PORTS_PER_PAGE).contains(&occupied) {
        signal_pressure(&key.destination);
    }

    match result {
        PageVisit::Reserved(slot) => {
            PageVisit::Reserved(FIRST_SOURCE_PORT + key.page as u16 * PORTS_PER_PAGE + slot)
        }
        other => other,
    }
}

/// Set one bit while holding the page lock. A full-word bit is set only when
/// every port in that word has an owner.
#[inline(always)]
unsafe fn reserve_bit(page: *mut PortPage, slot: Option<u16>) -> PageVisit {
    if (*page).occupied_count == REMOVING_PAGE {
        return PageVisit::Removing;
    }

    let (word, bit) = if let Some(slot) = slot {
        (
            (usize::from(slot) / u64::BITS as usize) & (WORDS_PER_PAGE - 1),
            u32::from(slot) % u64::BITS,
        )
    } else {
        let available_words = !(*page).full_words;
        if available_words == 0 {
            return PageVisit::Full;
        }

        // Keep the mask in the BPF instructions so the verifier can see that
        // the trailing-zero calculation picks one of the 16 words.
        let first = core::hint::black_box(available_words.trailing_zeros());
        let word = first as usize & (WORDS_PER_PAGE - 1);
        let available_bits = !(*page).occupied[word];
        (word, available_bits.trailing_zeros() & (u64::BITS - 1))
    };

    let mask = 1u64 << bit;
    let occupied = (*page).occupied[word];
    if occupied & mask != 0 {
        return PageVisit::Full;
    }

    let occupied = occupied | mask;
    (*page).occupied[word] = occupied;
    (*page).occupied_count += 1;
    if occupied == u64::MAX {
        (*page).full_words |= 1u16 << word;
    }

    PageVisit::Reserved((word as u16) * u64::BITS as u16 + bit as u16)
}

/// Return a port only after removing its reverse record. An empty page is
/// marked under the lock before deletion so a concurrent search cannot refill it.
#[inline(never)]
pub(crate) fn release_port(port: &TranslatedPort) {
    let offset = u16::from_be(port.source_port) - FIRST_SOURCE_PORT;
    let key = page_key(port, u32::from(offset / PORTS_PER_PAGE));
    let Some(page) = NODEPORT_PORT_PAGES.get_ptr_mut(&key) else {
        return;
    };

    let slot = offset % PORTS_PER_PAGE;
    let word = usize::from(slot) / u64::BITS as usize;
    let mask = 1u64 << (u32::from(slot) % u64::BITS);
    let removing = unsafe {
        let page_lock = addr_of_mut!((*page).lock);
        lock(page_lock);

        if (*page).occupied[word] & mask == 0 {
            unlock(page_lock);
            return;
        }
        (*page).occupied[word] &= !mask;
        (*page).full_words &= !(1u16 << word);
        (*page).occupied_count -= 1;
        let removing = (*page).occupied_count == 0;
        if removing {
            (*page).occupied_count = REMOVING_PAGE;
        }

        unlock(page_lock);
        removing
    };

    if removing {
        let _ = NODEPORT_PORT_PAGES.remove(&key);
    }
}

/// Leave one pending measurement per destination until the controller polls it.
#[inline(always)]
fn signal_pressure(destination: &PortDestination) {
    if unsafe { NODEPORT_PRESSURE.get(destination) }.is_none() {
        let _ = NODEPORT_PRESSURE.insert(destination, 1, BPF_NOEXIST as u64);
    }
}

/// Group a port by all the fields a reply can use to distinguish its flow.
#[inline(always)]
fn page_key(port: &TranslatedPort, page: u32) -> PortPageKey {
    PortPageKey {
        destination: PortDestination::from(port),
        source_ip: port.source_ip,
        page,
    }
}
