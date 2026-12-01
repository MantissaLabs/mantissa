//! Select an installed source address for an opening flow.
//! Established flows keep the source recorded in their ownership entry.

use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    btf_maps::{Array, HashOfMaps},
    helpers::bpf_get_prandom_u32,
    macros::btf_map,
};

use super::nodeport_flow_keys::{SourceHeader, SourceSlot, TranslatedPort, SOURCE_TABLE_FLAGS};
use super::nodeport_ports::{reserve_port, PortReservation};

type SourceTable = Array<SourceSlot, 1, { SOURCE_TABLE_FLAGS as usize }>;

#[btf_map]
static NODEPORT_SOURCES: HashOfMaps<u32, SourceTable, 256, { BPF_F_NO_PREALLOC as usize }> =
    HashOfMaps::new();

/// Read the private interface MAC and MSS without copying its address list.
#[inline(always)]
pub fn source_header(overlay_ifindex: u32) -> Option<&'static SourceHeader> {
    let table = unsafe { NODEPORT_SOURCES.get(&overlay_ifindex) }?;
    Some(unsafe { &table.get(0)?.header })
}

/// Try a random address first, then its neighbor if the first has no usable
/// ports. Starting at a random slot lets future packets reach every address.
#[inline(always)]
pub(crate) fn reserve_from_endpoint(port: &mut TranslatedPort, preferred: u16) -> Option<u16> {
    let table = unsafe { NODEPORT_SOURCES.get(&port.overlay_ifindex) }?;
    let count = unsafe { table.get(0)?.header.count };
    if count == 0 {
        return None;
    }

    let slot = (unsafe { bpf_get_prandom_u32() }) % count + 1;
    port.source_ip = unsafe { table.get(slot)?.address };
    match reserve_port(port, preferred) {
        PortReservation::Reserved(number) => return Some(number),
        PortReservation::MapFailure => return None,
        PortReservation::Unavailable if count == 1 => return None,
        PortReservation::Unavailable => {}
    }

    // Trying a second address covers the transition while the first fills up.
    // A node-wide map failure cannot be resolved by using another address.
    let next = if slot == count { 1 } else { slot + 1 };
    port.source_ip = unsafe { table.get(next)?.address };
    match reserve_port(port, preferred) {
        PortReservation::Reserved(number) => Some(number),
        PortReservation::Unavailable | PortReservation::MapFailure => None,
    }
}
