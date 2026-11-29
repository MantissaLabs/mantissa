#[cfg(any(test, target_arch = "bpf"))]
use super::nodeport_socket_key::NodePortSocketKey;

/// One rule holds at most the 64 source ranges allowed in a task manifest.
pub const SOURCE_POLICY_PREFIX_CAPACITY: usize = 64;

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
