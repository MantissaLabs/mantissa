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

/// Identifies the addresses and ports a reply carries on the overlay. Different backends
/// can use the same translated port because their replies carry different source addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TranslatedPort {
    pub backend_ip: [u8; 16],
    pub source_ip: [u8; 16],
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
    pub index: FlowIndex,
    pub backend_mac: [u8; 6],
    pub public_port: u16,
}

/// Points to one allocation of a reusable translated port.
#[cfg(target_arch = "bpf")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowIndex {
    pub issued_at_ns: u64,
    pub port: TranslatedPort,
    pub padding: [u8; 4],
}

#[cfg(any(test, target_arch = "bpf"))]
pub const FIRST_SOURCE_PORT: u16 = 1024;
#[cfg(not(target_arch = "bpf"))]
pub const PORT_PAGES_MAP: &str = "NODEPORT_PORT_PAGES";
#[cfg(target_arch = "bpf")]
pub const TCP_IDLE_NS: u64 = 7_440_000_000_000;
#[cfg(target_arch = "bpf")]
pub const UDP_IDLE_NS: u64 = 300_000_000_000;

/// The host-access interface that supplies the routing context for a private endpoint reply.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReplyPath {
    /// Local replies enter here. For external replies, use it for the forwarding lookup.
    pub host_ifindex: u32,
    /// Ethernet destination for replies delivered to a publisher-local client.
    pub host_mac: [u8; 6],
    /// The bridge can also flood unrelated frames to this port. Filter them by this MAC.
    pub private_mac: [u8; 6],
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
    pub public_port: u16,
    pub padding: [u8; 6],
}
