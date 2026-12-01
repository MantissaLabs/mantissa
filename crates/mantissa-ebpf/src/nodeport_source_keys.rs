#[cfg(any(test, target_arch = "bpf"))]
use super::nodeport_socket_key::NodePortSocketKey;

#[cfg(not(target_arch = "bpf"))]
pub const SOURCE_RULES_MAP: &str = "NODEPORT_SOURCE_RULES";
#[cfg(not(target_arch = "bpf"))]
pub const SOURCE_PREFIXES_MAP: &str = "NODEPORT_SOURCE_PREFIXES";

pub type SourcePrefix = [u8; 21];
pub const SOURCE_RULE_BITS: u32 = 40;

/// Put the rule generation and address family before the network bytes.
/// Even an all-addresses rule must match both fields.
#[inline(always)]
pub fn source_prefix(generation: u32, family: u8, address: &[u8; 16]) -> SourcePrefix {
    let mut prefix = [0; 21];
    prefix[..4].copy_from_slice(&generation.to_be_bytes());
    prefix[4] = family;
    prefix[5..].copy_from_slice(address);
    prefix
}

/// Put IPv4 in the first four bytes so its prefix lengths work with the shared trie key.
#[inline(always)]
pub fn ipv4_source_bytes(address: [u8; 4]) -> [u8; 16] {
    let mut bytes = [0; 16];
    bytes[..4].copy_from_slice(&address);
    bytes
}

/// Supplies the public socket and original client address to the source policy test classifier.
#[cfg(any(test, target_arch = "bpf"))]
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourcePolicyProbe {
    pub socket: NodePortSocketKey,
    pub client_address: [u8; 16],
}
