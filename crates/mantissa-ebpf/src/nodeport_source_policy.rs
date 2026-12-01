use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    btf_maps::{lpm_trie::Key, HashMap, LpmTrie},
    macros::btf_map,
};

use super::{
    nodeport_socket_key::NodePortSocketKey,
    nodeport_source_keys::{ipv4_source_bytes, source_prefix, SourcePrefix, SOURCE_RULE_BITS},
};

#[btf_map]
static NODEPORT_SOURCE_RULES: HashMap<
    NodePortSocketKey,
    u32,
    1024,
    { BPF_F_NO_PREALLOC as usize },
> = HashMap::new();

#[btf_map]
static NODEPORT_SOURCE_PREFIXES: LpmTrie<SourcePrefix, u8, 16384> = LpmTrie::new();

/// Read the rule selected for this socket before matching the original client.
/// Prefixes staged under a different generation grant no access.
#[inline(always)]
pub fn source_is_allowed(socket: &NodePortSocketKey, address: &[u8; 16]) -> bool {
    let Some(generation) = (unsafe { NODEPORT_SOURCE_RULES.get(socket) }) else {
        return false;
    };

    let prefix = source_prefix(*generation, socket.family(), address);
    let key = Key::new(SOURCE_RULE_BITS + 128, prefix);
    NODEPORT_SOURCE_PREFIXES.get(&key).is_some()
}

/// Match an IPv4 client before ingress or egress changes its original address.
#[inline(never)]
pub fn ipv4_source_is_allowed(node_ip: u32, source: u32, port: u16, protocol: u8) -> bool {
    let socket = NodePortSocketKey::ipv4(node_ip.to_ne_bytes(), port, protocol);
    source_is_allowed(&socket, &ipv4_source_bytes(source.to_ne_bytes()))
}

/// Match an IPv6 client against the current rule for its public socket.
#[inline(never)]
pub fn ipv6_source_is_allowed(
    node_ip: &[u8; 16],
    source: &[u8; 16],
    port: u16,
    protocol: u8,
) -> bool {
    let socket = NodePortSocketKey::ipv6(*node_ip, port, protocol);
    source_is_allowed(&socket, source)
}
