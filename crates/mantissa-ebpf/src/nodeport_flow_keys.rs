/// One original flow. The publication ID identifies the destination address, port and protocol.
/// The origin keeps an external packet from looking up a flow that started on loopback.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientFlow {
    pub client_ip: [u8; 16],
    pub publication_id: u64,
    pub client_port: u16,
    pub origin: u8,
    pub padding: [u8; 5],
}

/// Identifies a translated port on an overlay's host-access address. Include the backend
/// IP so that different backends can reply to the same port without sharing an allocation.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TranslatedPort {
    pub backend_ip: [u8; 16],
    pub overlay_ifindex: u32,
    pub source_port: u16,
    pub target_port: u16,
    pub protocol: u8,
    pub family: u8,
    pub padding: [u8; 2],
}

/// Carries a manager request to the BPF reclaimer. An allocation of zero checks expiry.
/// A timestamp asks the kernel to retire that specific allocation after withdrawal.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReclaimRequest {
    pub allocation: u64,
    pub port: TranslatedPort,
    pub padding: [u8; 4],
}

/// Carries the destination saved when the first request picked a backend. Subsequent
/// requests reuse it, including after discovery publishes a new backend table.
#[cfg(target_arch = "bpf")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct FlowTarget {
    pub port: TranslatedPort,
    pub backend_mac: [u8; 6],
    pub padding: [u8; 2],
}

/// Points to one allocation of a reusable translated port.
#[cfg(target_arch = "bpf")]
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowIndex {
    pub issued_at_ns: u64,
    pub port: TranslatedPort,
    pub padding: [u8; 4],
}

pub const PORTS_PER_POOL: usize = 64;
#[cfg(target_arch = "bpf")]
pub const TCP_IDLE_NS: u64 = 300_000_000_000;
#[cfg(target_arch = "bpf")]
pub const UDP_IDLE_NS: u64 = 30_000_000_000;
pub const PORT_REUSE_NS: u64 = 30_000_000_000;

/// Selects the held ports for one overlay, address family, and transport protocol.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PortPoolKey {
    pub overlay_ifindex: u32,
    pub protocol: u8,
    pub family: u8,
    pub padding: [u8; 2],
}

/// Advertises ports after every bind has succeeded. Storing them in packet byte order lets
/// the hooks compare or write them directly when translating packets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PortPool {
    pub address: [u8; 16],
    pub ports: [u16; PORTS_PER_POOL],
}

#[cfg(any(test, target_arch = "bpf"))]
pub const PROBE_REQUEST: u32 = 1;
#[cfg(any(test, target_arch = "bpf"))]
pub const PROBE_REPLY: u32 = 2;
#[cfg(any(test, target_arch = "bpf"))]
pub const PROBE_RECLAIM: u32 = 3;
#[cfg(any(test, target_arch = "bpf"))]
pub const PROBE_ALLOCATE: u32 = 4;

/// Supplies a deterministic clock and the inputs for one kernel flow test.
#[repr(C)]
#[cfg(any(test, target_arch = "bpf"))]
#[derive(Clone, Copy)]
pub struct FlowProbe {
    pub client: ClientFlow,
    pub port: TranslatedPort,
    pub operation: u32,
    pub now_ns: u64,
    pub idle_ns: u64,
    pub reuse_delay_ns: u64,
}
