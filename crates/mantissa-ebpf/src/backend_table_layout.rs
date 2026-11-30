//! Map layout shared by discovery and the eBPF programs that select service backends.

pub const MAX_BACKENDS: usize = 1024;
pub const HEADER_SLOT: u32 = 0;
pub const FIRST_BACKEND_SLOT: u32 = 1;
pub const IPV4_BACKEND_TABLE_MAP: &str = "LB_BACKEND_SETS";
pub const IPV6_BACKEND_TABLE_MAP: &str = "LB_BACKEND_SETS_V6";

// Linux BPF_F_INNER_MAP lets the publisher size each array to its actual backend count.
pub const BACKEND_TABLE_FLAGS: u32 = 1 << 12;

/// The address and MAC needed to forward a packet to one backend.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendEndpoint {
    /// IPv6 bytes, or four IPv4 bytes after twelve zero bytes.
    pub address: [u8; 16],

    /// Destination MAC for the selected backend's overlay attachment.
    pub mac: [u8; 6],

    /// Fill the remaining bytes so the endpoint and header have the same size.
    pub padding: [u8; 2],
}

/// The metadata at slot zero describes the backends in the same array.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendTableHeader {
    /// Number of endpoints stored after this header.
    pub count: u32,

    /// Fill the bytes between the count and fingerprint.
    pub padding: [u8; 4],

    /// A digest of the endpoints in slot order. Discovery uses it to skip unchanged updates.
    pub fingerprint: [u8; 16],
}

/// Slot zero holds a header. Every subsequent slot holds one backend.
#[repr(C)]
#[derive(Clone, Copy)]
pub union BackendTableSlot {
    pub header: BackendTableHeader,
    pub backend: BackendEndpoint,
}
