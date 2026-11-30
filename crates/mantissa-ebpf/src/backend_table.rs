//! Backend selection shared by eBPF programs that forward service traffic.

use aya_ebpf::btf_maps::Array;

use crate::{
    backend_table_layout::{
        BackendEndpoint, BackendTableSlot, BACKEND_TABLE_FLAGS, FIRST_BACKEND_SLOT, HEADER_SLOT,
        MAX_BACKENDS,
    },
    lb::{Flow4, Flow6},
};

// The kernel uses this one-slot array as a template. Discovery allocates each published array
// with enough slots for the header and its backends.
pub type BackendTable = Array<BackendTableSlot, 1, { BACKEND_TABLE_FLAGS as usize }>;

/// Read the count and choose a backend from the same table. Discovery can
/// publish a replacement while a packet still holds a reference to this table.
#[inline(always)]
pub fn select_backend(table: &BackendTable, hash: u64) -> Option<BackendEndpoint> {
    let header = unsafe { table.get(HEADER_SLOT)?.header };
    if header.count == 0 || header.count > MAX_BACKENDS as u32 {
        return None;
    }

    let slot = FIRST_BACKEND_SLOT + (hash % u64::from(header.count)) as u32;
    Some(unsafe { table.get(slot)?.backend })
}

/// Hash the IPv4 flow so new connections spread across the published backends.
#[inline(always)]
pub fn hash_flow_v4(flow: &Flow4) -> u64 {
    let mut acc = (flow.src as u64) ^ ((flow.dst as u64) << 7);
    acc ^= ((flow.src_port as u64) << 32) ^ ((flow.dst_port as u64) << 19);
    acc ^= (flow.proto as u64) << 48;
    acc ^= (flow.dst as u64) << 5;
    mix64(acc)
}

/// Include both halves of each IPv6 address when spreading new connections.
#[inline(always)]
pub fn hash_flow_v6(flow: &Flow6) -> u64 {
    let src_mix = fold_u64_chunks(&flow.src);
    let dst_mix = fold_u64_chunks(&flow.dst);
    let mut acc = src_mix ^ (dst_mix << 7);
    acc ^= ((flow.src_port as u64) << 32) ^ ((flow.dst_port as u64) << 19);
    acc ^= (flow.proto as u64) << 48;
    acc ^= dst_mix << 5;
    mix64(acc)
}

/// Fold a 16-byte IPv6 address into one stable 64-bit hash input.
fn fold_u64_chunks(bytes: &[u8; 16]) -> u64 {
    let mut head = [0u8; 8];
    head.copy_from_slice(&bytes[..8]);
    let mut tail = [0u8; 8];
    tail.copy_from_slice(&bytes[8..]);
    mix64(u64::from_be_bytes(head)) ^ mix64(u64::from_be_bytes(tail))
}

/// Spread changes in the flow key across the hash bits used to pick a backend slot.
#[inline(always)]
fn mix64(mut value: u64) -> u64 {
    value ^= value >> 33;
    value = value.wrapping_mul(0xff51afd7ed558ccd);
    value ^= value >> 33;
    value = value.wrapping_mul(0xc4ceb9fe1a85ec53);
    value ^ (value >> 33)
}
