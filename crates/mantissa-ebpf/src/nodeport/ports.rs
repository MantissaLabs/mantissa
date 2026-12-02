//! Track unavailable ports in sparse pages. A reverse flow record keeps its bit
//! set through retirement, so the allocator can skip live and quarantined ports.

use core::{ffi::c_void, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_get_prandom_u32, bpf_loop, bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use super::flow_events as events;
use super::flow_keys::{
    PortDestination, PortPage, PortPageKey, TranslatedPort, FIRST_SOURCE_PORT, PAGE_COUNT,
    PORTS_PER_PAGE, REMOVING_PAGE, WORDS_PER_PAGE,
};
use super::sources::{source_table, SourceTable};

const KEY_EXISTS: i32 = -17;
const PAGE_PRESSURE: u16 = PORTS_PER_PAGE * 3 / 4;

// Eight source addresses fit in a full pass. Larger pools share the same limit.
const MAX_PAGE_VISITS: u32 = 512;

// A value outside the page's slot range lets the allocator take any free bit.
const ANY_PAGE_SLOT: u16 = PORTS_PER_PAGE;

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

/// Tell the search whether to move on, record contention, or stop on a map failure.
enum PageVisit {
    Reserved(u16),
    Full,
    Removing,
    MapUnavailable,
}

/// Carry the next page and address through the bounded kernel loop.
struct PortSearch<'a> {
    table: &'a SourceTable,
    key: PortPageKey,
    count: u32,
    start_slot: u32,
    slot: u32,
    chosen_port: u16,
    contended: bool,
    map_unavailable: bool,
}

/// Try the client's port on the first address. If that port is busy, check
/// one page per address in turn. This lets the search reach other addresses
/// even when the first one has no free ports.
#[inline(never)]
pub(super) fn reserve_port(port: &mut TranslatedPort, preferred: u16) -> Option<u16> {
    let table = source_table(port.overlay_ifindex)?;
    let count = unsafe { table.get(0)?.header.count };
    if count == 0 {
        return None;
    }

    let start_slot = (unsafe { bpf_get_prandom_u32() } % count) + 1;
    port.source_ip = unsafe { table.get(start_slot)?.address };

    if preferred >= FIRST_SOURCE_PORT {
        match reserve_preferred(port, preferred) {
            PageVisit::Reserved(number) => return Some(number),
            PageVisit::Full | PageVisit::Removing => {}
            PageVisit::MapUnavailable => {
                events::record(events::FLOW_MAP_INSERT_FAILURE);
                return None;
            }
        }
    }

    let start_page = unsafe { bpf_get_prandom_u32() } % PAGE_COUNT;
    let total_pages = count.saturating_mul(PAGE_COUNT);
    let mut search = PortSearch {
        table,
        key: page_key(port, start_page),
        count,
        start_slot,
        slot: start_slot,
        chosen_port: 0,
        contended: false,
        map_unavailable: false,
    };

    unsafe {
        bpf_loop(
            total_pages.min(MAX_PAGE_VISITS),
            visit_page as *mut c_void,
            (&raw mut search).cast(),
            0,
        );
    }

    if search.chosen_port != 0 {
        port.source_ip = search.key.source_ip;
        return Some(search.chosen_port);
    }

    let event = if search.map_unavailable {
        events::FLOW_MAP_INSERT_FAILURE
    } else if total_pages > MAX_PAGE_VISITS {
        events::PORT_SEARCH_BUDGET
    } else if search.contended {
        events::PORT_SEARCH_CONTENTION
    } else {
        events::PORT_RANGE_FULL
    };
    events::record(event);
    None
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
    reserve_in_page(&key, offset % PORTS_PER_PAGE)
}

/// Check the same page on each address before moving on to the next page.
unsafe extern "C" fn visit_page(_: u32, context: *mut c_void) -> i64 {
    let search = &mut *context.cast::<PortSearch<'_>>();
    let Some(address) = search.table.get(search.slot) else {
        search.contended = true;
        return 1;
    };
    search.key.source_ip = address.address;

    match reserve_in_page(&search.key, ANY_PAGE_SLOT) {
        PageVisit::Reserved(number) => {
            search.chosen_port = number;
            return 1;
        }
        PageVisit::Full => {}
        PageVisit::Removing => search.contended = true,
        PageVisit::MapUnavailable => {
            search.map_unavailable = true;
            return 1;
        }
    }

    search.slot = if search.slot == search.count {
        1
    } else {
        search.slot.wrapping_add(1)
    };
    if search.slot == search.start_slot {
        search.key.page = search.key.page.wrapping_add(1) % PAGE_COUNT;
    }

    0
}

/// Look up the page or create it on first use. A different CPU may remove an
/// empty page between lookup and lock acquisition, so check the removal marker.
#[allow(
    clippy::needless_borrows_for_generic_args,
    reason = "the empty page stays in static storage to limit BPF stack usage"
)]
#[inline(never)]
fn reserve_in_page(key: &PortPageKey, slot: u16) -> PageVisit {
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
unsafe fn reserve_bit(page: *mut PortPage, slot: u16) -> PageVisit {
    if (*page).occupied_count == REMOVING_PAGE {
        return PageVisit::Removing;
    }

    let (word, bit) = if slot < PORTS_PER_PAGE {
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
    let key = &page_key(port, u32::from(offset / PORTS_PER_PAGE));
    let Some(page) = NODEPORT_PORT_PAGES.get_ptr_mut(key) else {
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
        let _ = NODEPORT_PORT_PAGES.remove(key);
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
