use super::nodeport_socket_key::NodePortSocketKey;

/// Each intersection range comes from one of the two grants, which allow 64 prefixes each.
pub const SOURCE_POLICY_PREFIX_CAPACITY: usize = 128;

/// Supplies the public socket and original client address to the source policy test classifier.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SourcePolicyProbe {
    pub socket: NodePortSocketKey,
    pub client_address: [u8; 16],
}
