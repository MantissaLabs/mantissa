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

/// One port reservation within an overlay. VIPs that share a target port compete for this key.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TranslatedPort {
    pub overlay_ifindex: u32,
    pub source_port: u16,
    pub target_port: u16,
    pub protocol: u8,
    pub family: u8,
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

pub const PROBE_REQUEST: u32 = 1;
pub const PROBE_REPLY: u32 = 2;
pub const PROBE_RECLAIM: u32 = 3;

/// Supplies a deterministic clock and the inputs for one kernel flow test.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FlowProbe {
    pub client: ClientFlow,
    pub port: TranslatedPort,
    pub vip: [u8; 16],
    pub operation: u32,
    pub now_ns: u64,
    pub idle_ns: u64,
    pub reuse_delay_ns: u64,
}
