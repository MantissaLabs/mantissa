//! Track unavailable ports in sparse pages. A reverse flow record keeps its bit
//! set through retirement, so the allocator can skip live and quarantined ports.

use core::{ffi::c_void, ptr::addr_of_mut};

use aya_ebpf::{
    bindings::{bpf_spin_lock, BPF_F_NO_PREALLOC, BPF_NOEXIST},
    btf_maps::HashMap,
    helpers::{bpf_get_prandom_u32, bpf_loop, bpf_spin_lock as lock, bpf_spin_unlock as unlock},
    macros::btf_map,
};

use crate::nodeport_flow_events as events;
use crate::nodeport_flow_keys::{TranslatedPort, FIRST_SOURCE_PORT};

const PORTS_PER_PAGE: u16 = 1024;
const PAGE_COUNT: u32 = (u16::MAX as u32 + 1 - FIRST_SOURCE_PORT as u32) / PORTS_PER_PAGE as u32;
const WORDS_PER_PAGE: usize = PORTS_PER_PAGE as usize / u64::BITS as usize;
const REMOVING_PAGE: u16 = u16::MAX;
const KEY_EXISTS: i32 = -17;

/// Ports are shared only when replies identify different destinations or
/// translated addresses. Each page covers a consecutive part of that range.
#[repr(C)]
struct PortPageKey {
    backend_ip: [u8; 16],
    source_ip: [u8; 16],
    overlay_ifindex: u32,
    target_port: u16,
    protocol: u8,
    family: u8,
    page: u32,
}

/// One bit per held port. The summary skips entire words when looking for space.
/// The lock protects both the bitmap and the decision to remove an empty page.
#[repr(C)]
struct PortPage {
    lock: bpf_spin_lock,
    occupied_count: u16,
    full_words: u16,
    occupied: [u64; WORDS_PER_PAGE],
}

static EMPTY_PAGE: PortPage = PortPage {
    lock: bpf_spin_lock { val: 0 },
    occupied_count: 0,
    full_words: 0,
    occupied: [0; WORDS_PER_PAGE],
};

#[btf_map]
static NODEPORT_PORT_PAGES: HashMap<PortPageKey, PortPage, 8192, { BPF_F_NO_PREALLOC as usize }> =
    HashMap::new();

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
pub(crate) fn reserve_port(port: &TranslatedPort, preferred: u16) -> Option<u16> {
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
        return Some(search.chosen_port);
    }

    let event = if search.map_unavailable {
        events::FLOW_MAP_INSERT_FAILURE
    } else if search.removing {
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

    let result = unsafe {
        let page_lock = addr_of_mut!((*page).lock);
        lock(page_lock);
        let result = reserve_bit(page, slot);
        unlock(page_lock);
        result
    };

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

        let word = first_available_word(available_words);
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

/// Find the first set bit in the word summary. Halve the search at each step
/// so the verifier can also see that the resulting array index is below 16.
#[inline(always)]
fn first_available_word(mut available: u16) -> usize {
    let mut word = 0;
    if available & 0xff == 0 {
        available >>= 8;
        word += 8;
    }
    if available & 0xf == 0 {
        available >>= 4;
        word += 4;
    }
    if available & 3 == 0 {
        available >>= 2;
        word += 2;
    }
    word + usize::from(available & 1 == 0)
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

/// Group a port by all the fields a reply can use to distinguish its flow.
#[inline(always)]
fn page_key(port: &TranslatedPort, page: u32) -> PortPageKey {
    PortPageKey {
        backend_ip: port.backend_ip,
        source_ip: port.source_ip,
        overlay_ifindex: port.overlay_ifindex,
        target_port: port.target_port,
        protocol: port.protocol,
        family: port.family,
        page,
    }
}
