//! Select an installed source address for an opening flow.
//! Established flows keep the source recorded in their ownership entry.

use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    btf_maps::{Array, HashOfMaps},
    macros::btf_map,
};

use super::nodeport_flow_keys::{SourceHeader, SourceSlot, SOURCE_TABLE_FLAGS};

pub(super) type SourceTable = Array<SourceSlot, 1, { SOURCE_TABLE_FLAGS as usize }>;

#[btf_map]
static NODEPORT_SOURCES: HashOfMaps<u32, SourceTable, 256, { BPF_F_NO_PREALLOC as usize }> =
    HashOfMaps::new();

/// Read the private interface MAC and MSS without copying its address list.
#[inline(always)]
pub fn source_header(overlay_ifindex: u32) -> Option<&'static SourceHeader> {
    let table = source_table(overlay_ifindex)?;
    Some(unsafe { &table.get(0)?.header })
}

/// Open the installed source table for an overlay before looking for a port.
#[inline(always)]
pub(super) fn source_table(overlay_ifindex: u32) -> Option<&'static SourceTable> {
    unsafe { NODEPORT_SOURCES.get(&overlay_ifindex) }
}
