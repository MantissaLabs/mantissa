use aya_ebpf::{
    bindings::BPF_F_NO_PREALLOC,
    btf_maps::{lpm_trie::Key, HashOfMaps, LpmTrie},
    macros::btf_map,
};

use crate::{
    nodeport_socket_key::NodePortSocketKey, nodeport_source_keys::SOURCE_POLICY_PREFIX_CAPACITY,
};

type SourcePrefixes = LpmTrie<[u8; 16], u8, SOURCE_POLICY_PREFIX_CAPACITY>;

// One entry points to all the allowed prefixes for a socket. Replacing that entry makes the
// complete new list visible without changing another socket's policy.
#[btf_map]
static NODEPORT_SOURCE_RULES: HashOfMaps<
    NodePortSocketKey,
    SourcePrefixes,
    1024,
    { BPF_F_NO_PREALLOC as usize },
> = HashOfMaps::new();

/// Check an external client's address against the complete rule for the public socket.
/// A socket without an installed rule or a matching prefix grants no external access.
#[inline(always)]
pub fn source_is_allowed(socket: &NodePortSocketKey, address: &[u8; 16]) -> bool {
    let key = Key::new(128, *address);
    unsafe { NODEPORT_SOURCE_RULES.get_value(socket, &key) }.is_some()
}
