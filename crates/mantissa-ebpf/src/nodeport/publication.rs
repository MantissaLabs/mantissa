use aya_ebpf::{
    btf_maps::SockHash,
    helpers::{bpf_map_lookup_elem, bpf_sk_release},
    macros::{btf_map, map},
    maps::HashMap,
};

use super::publication_layout::{NodePortEntry, NodePortEntry6, NodePortKey};
use super::socket_key::NodePortSocketKey;

const SPARSE_MAP_FLAGS: u32 = aya_ebpf::bindings::BPF_F_NO_PREALLOC;

#[map]
pub static NODEPORT_VIPS: HashMap<NodePortKey, NodePortEntry> =
    HashMap::pinned(1024, SPARSE_MAP_FLAGS);

#[map]
pub static NODEPORT_VIPS_V6: HashMap<NodePortKey, NodePortEntry6> =
    HashMap::pinned(1024, SPARSE_MAP_FLAGS);

// Linux removes a public reservation when the socket closes. A surviving TC classifier
// then leaves that port available for an ordinary host listener.
#[btf_map]
static NODEPORT_SOCKS: SockHash<NodePortSocketKey, 1024> = SockHash::new();

/// Check the publisher still holds the IPv4 address and port. Use a separate BPF stack frame
/// for the key so callers have space for packet parsing and rewriting.
#[inline(never)]
pub fn owns_ipv4_socket(address: u32, port: u16, protocol: u8) -> bool {
    owns_socket(NodePortSocketKey::ipv4(
        address.to_ne_bytes(),
        port,
        protocol,
    ))
}

/// Check for a live IPv6 reservation before a packet hook treats the port as its own.
#[inline(never)]
pub fn owns_ipv6_socket(address: &[u8; 16], port: u16, protocol: u8) -> bool {
    owns_socket(NodePortSocketKey::ipv6(*address, port, protocol))
}

/// Check that the live publisher still owns the socket before translating either direction.
#[inline(always)]
fn owns_socket(key: NodePortSocketKey) -> bool {
    let socket = unsafe {
        bpf_map_lookup_elem(
            (&raw const NODEPORT_SOCKS).cast_mut().cast(),
            (&raw const key).cast(),
        )
    };
    if socket.is_null() {
        return false;
    }

    unsafe { bpf_sk_release(socket) };
    true
}
