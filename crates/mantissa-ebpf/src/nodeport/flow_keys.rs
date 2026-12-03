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

/// Identify one backend whose destination port and protocol share the source ranges.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PortDestination {
    pub backend_ip: [u8; 16],
    pub overlay_ifindex: u32,
    pub target_port: u16,
    pub protocol: u8,
    pub family: u8,
}

impl From<&TranslatedPort> for PortDestination {
    /// Use the same backend identity for allocation and pressure sampling.
    #[inline(always)]
    fn from(port: &TranslatedPort) -> Self {
        Self {
            backend_ip: port.backend_ip,
            overlay_ifindex: port.overlay_ifindex,
            target_port: port.target_port,
            protocol: port.protocol,
            family: port.family,
        }
    }
}

/// Locate one bitmap page so userspace can read occupancy without walking the flow map.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PortPageKey {
    pub destination: PortDestination,
    pub source_ip: [u8; 16],
    pub page: u32,
}

pub const PORTS_PER_PAGE: u16 = 1024;
pub const PORT_COUNT: u32 = u16::MAX as u32 + 1 - FIRST_SOURCE_PORT as u32;
pub const PAGE_COUNT: u32 = PORT_COUNT / PORTS_PER_PAGE as u32;
pub const WORDS_PER_PAGE: usize = PORTS_PER_PAGE as usize / u64::BITS as usize;
pub const REMOVING_PAGE: u16 = u16::MAX;

/// The count includes live flow claims and retired ports still waiting for reuse.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PortPage {
    #[cfg(target_arch = "bpf")]
    pub lock: aya_ebpf::bindings::bpf_spin_lock,
    #[cfg(not(target_arch = "bpf"))]
    pub lock: u32,
    pub occupied_count: u16,
    pub full_words: u16,
    pub occupied: [u64; WORDS_PER_PAGE],
}

#[cfg(not(target_arch = "bpf"))]
pub const PORT_PRESSURE_MAP: &str = "NODEPORT_PRESSURE";
#[cfg(not(target_arch = "bpf"))]
pub const SOURCE_TABLES_MAP: &str = "NODEPORT_SOURCES";
pub const SOURCE_TABLE_FLAGS: u32 = 1 << 12;

/// Metadata read from slot zero. Each later slot contains one installed address.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SourceHeader {
    pub mac: [u8; 6],
    pub tcp_mss: u16,
    pub count: u32,
    pub padding: [u8; 4],
}

/// Use fixed-size slots so an installed address list can be replaced atomically.
#[repr(C)]
#[derive(Clone, Copy)]
pub union SourceSlot {
    pub header: SourceHeader,
    pub address: [u8; 16],
}

/// TCP sequence numbers are in host byte order. UDP packets leave these fields at zero.
#[cfg(any(test, target_arch = "bpf"))]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpSegment {
    pub sequence: u32,
    pub acknowledgment: u32,
    pub payload_len: u32,
    pub flags: u8,
    pub padding: [u8; 3],
}

/// The reverse map owns this allocation until the translated port can be reused.
/// Packet processing and cleanup take the same lock before changing its state.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowRecord {
    #[cfg(target_arch = "bpf")]
    pub lock: aya_ebpf::bindings::bpf_spin_lock,
    #[cfg(not(target_arch = "bpf"))]
    pub lock: u32,
    pub state: u32,

    /// Identify this allocation even after a later flow reuses its port.
    pub issued_at_ns: u64,

    /// The idle deadline while the flow is live, or the reuse deadline after retirement.
    pub deadline_ns: u64,

    pub client: ClientFlow,
    pub backend_mac: [u8; 6],
    pub public_port: u16,
    pub transport_state: u8,
    pub transport_flags: u8,
    pub padding: [u8; 2],
    /// Retransmissions of the opening SYN have the same sequence number.
    pub client_initial_sequence: u32,
    pub sequences: TcpSequences,
    pub tail_padding: [u8; 4],
}

/// Sequence numbers used to distinguish closing packets from traffic on a replacement connection.
/// Only the packet holding the flow record's lock can advance them.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TcpSequences {
    /// The latest cumulative acknowledgment from the backend and the end of data sent by the client.
    pub client_acknowledged: u32,
    pub client_sent: u32,
    /// The backend acknowledges this sequence after it receives the client's FIN and any preceding data.
    pub client_fin_end: u32,
    /// The range of backend data the client can acknowledge, including data sent with the SYN.
    pub backend_acknowledged: u32,
    pub backend_sent: u32,
}

pub const FLOW_LIVE: u32 = 0;
pub const FLOW_RETIRING: u32 = 1;
pub const FLOW_RETIRED: u32 = 2;
pub const FLOW_RECLAIMING: u32 = 3;

/// Carries a manager request to the BPF reclaimer. An allocation of zero checks expiry.
/// A timestamp asks the kernel to retire that specific allocation after withdrawal
/// or backend removal.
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
    pub tcp: TcpSegment,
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

pub const FIRST_SOURCE_PORT: u16 = 1024;
#[cfg(not(target_arch = "bpf"))]
pub const PORT_PAGES_MAP: &str = "NODEPORT_PORT_PAGES";
/// RFC 7857 recommends four idle minutes for a partially open TCP connection.
#[cfg(any(test, target_arch = "bpf"))]
pub const TCP_OPENING_IDLE_NS: u64 = 240_000_000_000;
pub const TCP_IDLE_NS: u64 = 7_440_000_000_000;
/// Time for TCP close packets to finish after both peers have sent FIN.
#[cfg(any(test, target_arch = "bpf"))]
pub const TCP_CLOSE_GRACE_NS: u64 = 10_000_000_000;
pub const UDP_IDLE_NS: u64 = 300_000_000_000;

/// Keep late backend replies away from a new owner after a translated port is retired.
#[inline(always)]
pub const fn reuse_delay(protocol: u8) -> u64 {
    if protocol == 6 {
        240_000_000_000
    } else {
        120_000_000_000
    }
}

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
#[cfg(any(test, target_arch = "bpf"))]
pub const PROBE_ADVANCE: u32 = 5;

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
    /// Set to one for a packet traveling from the backend to the client.
    pub reverse: u8,
    pub padding: u8,
    pub tcp: TcpSegment,
    pub tail_padding: [u8; 4],
}
