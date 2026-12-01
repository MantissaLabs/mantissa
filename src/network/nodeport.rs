use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

#[cfg(any(test, target_os = "linux"))]
use crate::network::addressing::resolve_advertise_ip;
use crate::services::registry::ServiceRegistry;

/// IP protocol number for TCP used by NodePort selector and dataplane keys.
const NODEPORT_PROTO_TCP: u8 = 6;
/// IP protocol number for UDP used by NodePort selector and dataplane keys.
const NODEPORT_PROTO_UDP: u8 = 17;
/// Default max entry count for one pinned NodePort VIP publication map.
#[cfg(test)]
const NODEPORT_VIP_CAPACITY: usize = crate::config::DEFAULT_NODEPORT_VIP_CAPACITY;
/// Default max entry count for one pinned NodePort forward or reverse flow map.
#[cfg(test)]
const NODEPORT_FLOW_CAPACITY: usize = crate::config::DEFAULT_NODEPORT_FLOW_CAPACITY;
/// Default max entry count for one pinned NodePort private endpoint map.
#[cfg(test)]
const NODEPORT_HOST_CAPACITY: usize = crate::config::DEFAULT_NODEPORT_HOST_CAPACITY;
/// Keep the userspace readers aligned with the ingress drop-reason map size in the tc ingress program.
#[cfg(target_os = "linux")]
const NODEPORT_INGRESS_DROP_REASON_COUNT: usize = 6;

/// Capacity limits for the pinned NodePort maps that back publication, private source addresses, and
/// public conntrack state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NodePortMapCapacities {
    vip: usize,
    host: usize,
    flow: usize,
}

impl NodePortMapCapacities {
    /// Resolve the current NodePort map-capacity configuration from the global config snapshot.
    fn from_config() -> Self {
        Self {
            vip: crate::config::nodeport_vip_capacity(),
            host: crate::config::nodeport_host_capacity(),
            flow: crate::config::nodeport_flow_capacity(),
        }
    }

    /// Convert the configured VIP-map capacity into Aya's `u32` max-entry type.
    #[cfg(target_os = "linux")]
    fn vip_u32(self) -> Result<u32> {
        checked_map_capacity("network.nodeport.vip_capacity", self.vip)
    }

    /// Convert the configured endpoint map capacity into Aya's `u32` max-entry type.
    #[cfg(target_os = "linux")]
    fn host_u32(self) -> Result<u32> {
        checked_map_capacity("network.nodeport.host_capacity", self.host)
    }

    /// Convert the configured public flow-map capacity into Aya's `u32` max-entry type.
    #[cfg(target_os = "linux")]
    fn flow_u32(self) -> Result<u32> {
        checked_map_capacity("network.nodeport.flow_capacity", self.flow)
    }
}

/// Declarative nodeport mapping that connects an external port to an overlay VIP.
#[derive(Clone, Debug)]
pub struct NodePortMapping {
    pub port: u16,
    pub vip: IpAddr,
    pub vip_port: u16,
    pub protocol: NodePortProtocol,
    pub manifest: NodePortManifest,
}

/// Carries the source ranges and deployment identity used to select the service VIP.
#[derive(Clone, Debug)]
pub struct NodePortManifest {
    pub service_id: Uuid,
    pub id: Uuid,
    pub generation: u64,
    pub source_cidrs: Arc<[String]>,
}

/// Identifies the public port and protocol requested in one network's publication update.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct NodePortSelector {
    pub port: u16,
    pub protocol: NodePortProtocol,
}

impl NodePortSelector {
    /// Keep TCP and UDP independent when they share a public port number.
    pub fn new(port: u16, protocol: NodePortProtocol) -> Self {
        Self { port, protocol }
    }
}

/// The selected manifest and address-family ranges confirmed by the publisher.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppliedSourcePolicy {
    pub manifest_id: Uuid,
    pub source_cidrs: Arc<[String]>,
}

/// Reports the installed socket and source rule from the same publication update.
/// A socket can serve local clients while the publisher has disabled external access.
#[derive(Clone, Debug)]
pub struct NodePortPublication {
    pub node_ip: IpAddr,
    pub generation: u64,
    pub source_policy: AppliedSourcePolicy,
    pub external_access_error: Option<String>,
}

/// Gives discovery the installed publication or error for each requested public socket.
pub type NodePortPublications = HashMap<NodePortSelector, Result<NodePortPublication, String>>;

/// Supported nodeport transport protocols for VIP exposure.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NodePortProtocol {
    Tcp,
    Udp,
}

impl NodePortProtocol {
    /// Use the published transport name in diagnostics and endpoint reports.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }

    /// Convert the nodeport protocol to the IP protocol number used in L4 headers.
    pub fn number(self) -> u8 {
        match self {
            NodePortProtocol::Tcp => NODEPORT_PROTO_TCP,
            NodePortProtocol::Udp => NODEPORT_PROTO_UDP,
        }
    }
}

/// Runtime lifecycle for the local nodeport dataplane manager.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodePortRuntimeState {
    Disabled,
    Pending,
    Ready,
    Degraded,
}

/// Aggregated packet counters for packets that matched the published NodePort dataplane path.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodePortPacketCounters {
    pub packets: u64,
    pub bytes: u64,
    pub drops: u64,
}

/// Breakdown of the ingress drop paths currently tracked by the NodePort tc program.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodePortIngressDropReasons {
    pub invalid_ipv4_headers: u64,
    pub invalid_l4_headers: u64,
    pub missing_host_entries: u64,
    pub nat_insert_failures: u64,
    pub rewrite_failures: u64,
    pub fragmented_ipv4_packets: u64,
}

/// Aggregated counters for NodePort conntrack and packet decisions.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NodePortFlowDiagnostics {
    pub ipv4_flow_pairs: usize,
    pub ipv6_flow_pairs: usize,
    pub flow_creates: u64,
    pub flow_retires: u64,
    pub flow_map_insert_failures: u64,
    pub port_range_full: u64,
    pub port_search_contention: u64,
    pub reverse_misses: u64,
    pub invalid_conntrack_transitions: u64,
    pub return_path_bypass_packets: u64,
    pub source_policy_drops: u64,
}

/// Why the current NodePort publication identity was chosen.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NodePortIdentitySource {
    NodePortIp,
    AdvertiseAddr,
    InterfaceAddress,
    Autodetect,
}

impl NodePortIdentitySource {
    /// Render one stable source label for diagnostics and operator-facing status output.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NodePortIp => "nodeport_ip",
            Self::AdvertiseAddr => "advertise_addr",
            Self::InterfaceAddress => "iface_address",
            Self::Autodetect => "autodetect",
        }
    }
}

impl std::fmt::Display for NodePortIdentitySource {
    /// Render the chosen NodePort identity source as stable text for logs and RPC output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Snapshot of node-local nodeport capability and resolved external identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodePortStatus {
    pub desired_enabled: bool,
    pub state: NodePortRuntimeState,
    pub source_mode: crate::config::NodePortSourceMode,
    pub identity_source: Option<NodePortIdentitySource>,
    pub resolved_iface: Option<String>,
    pub resolved_node_ip: Option<IpAddr>,
    pub active_networks: usize,
    pub active_ports: usize,
    pub active_host_networks: usize,
    pub vip_capacity: usize,
    pub host_capacity: usize,
    pub flow_capacity: usize,
    pub ingress_stats: Option<NodePortPacketCounters>,
    pub ingress_drop_reasons: Option<NodePortIngressDropReasons>,
    pub egress_stats: Option<NodePortPacketCounters>,
    pub flow_diagnostics: Option<NodePortFlowDiagnostics>,
    pub last_error: Option<String>,
    pub stats_error: Option<String>,
}

impl std::fmt::Display for NodePortRuntimeState {
    /// Render a stable, human-readable runtime state label for diagnostics and RPC output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodePortRuntimeState::Disabled => f.write_str("disabled"),
            NodePortRuntimeState::Pending => f.write_str("pending"),
            NodePortRuntimeState::Ready => f.write_str("ready"),
            NodePortRuntimeState::Degraded => f.write_str("degraded"),
        }
    }
}

/// Pick the configured NodePort IP identity, preferring the explicit `network.nodeport.ip`
/// override over the advertise address when both exist.
#[cfg(any(test, target_os = "linux"))]
fn configured_node_ip_from_sources(
    configured_node_ip: Option<IpAddr>,
    advertise_addr: Option<&str>,
) -> Option<IpAddr> {
    configured_node_ip.or_else(|| advertise_addr.and_then(resolve_advertise_ip))
}

/// Identify which explicit configuration source currently supplies the NodePort publication IP.
#[cfg(any(test, target_os = "linux"))]
fn configured_node_ip_source(
    configured_node_ip: Option<IpAddr>,
    advertise_addr: Option<&str>,
) -> Option<NodePortIdentitySource> {
    if configured_node_ip.is_some() {
        return Some(NodePortIdentitySource::NodePortIp);
    }
    if advertise_addr.and_then(resolve_advertise_ip).is_some() {
        return Some(NodePortIdentitySource::AdvertiseAddr);
    }
    None
}

/// Convert one configured NodePort map capacity into the `u32` value expected by Aya before the
/// kernel creates the pinned map.
#[cfg(target_os = "linux")]
fn checked_map_capacity(name: &str, value: usize) -> Result<u32> {
    u32::try_from(value)
        .map_err(|_| anyhow::anyhow!("configured {name} exceeds the kernel map size limit"))
}

/// Project the active-public-network count after one NodePort sync applies.
#[cfg(any(test, target_os = "linux"))]
fn projected_active_networks_after_sync(
    current_active_networks: usize,
    had_ports: bool,
    wants_mappings: bool,
) -> usize {
    match (had_ports, wants_mappings) {
        (true, false) => current_active_networks.saturating_sub(1),
        (false, true) => current_active_networks + 1,
        _ => current_active_networks,
    }
}

/// Return the first fixed-capacity violation that would make one NodePort sync unsafe to apply.
#[cfg(any(test, target_os = "linux"))]
fn nodeport_capacity_error(
    projected_active_ports: usize,
    projected_active_networks: usize,
    capacities: NodePortMapCapacities,
) -> Option<String> {
    if projected_active_ports > capacities.vip {
        return Some(format!(
            "nodeport VIP capacity exceeded: requested {projected_active_ports} active ports, limit {}",
            capacities.vip
        ));
    }
    if projected_active_networks > capacities.host {
        return Some(format!(
            "nodeport host-access capacity exceeded: requested {projected_active_networks} active public networks, limit {}",
            capacities.host
        ));
    }
    None
}

impl std::fmt::Display for NodePortProtocol {
    /// Render a stable, human-readable protocol label for logs and diagnostics.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NodePortProtocol::Tcp => f.write_str("tcp"),
            NodePortProtocol::Udp => f.write_str("udp"),
        }
    }
}

/// Poll recently busy destinations before they run out of translated ports.
#[cfg(target_os = "linux")]
pub(crate) const SNAT_PRESSURE_INTERVAL: std::time::Duration =
    std::time::Duration::from_millis(250);

/// A private overlay endpoint prepared by the network controller before NodePort uses it.
#[cfg(target_os = "linux")]
pub(crate) struct SourceEndpoint {
    pub mac: [u8; 6],
    pub addresses: Vec<IpAddr>,
}

/// Maintain host-NIC nodeport programs and their associated dataplane maps.
#[derive(Clone)]
pub struct NodePortManager {
    inner: Arc<AsyncMutex<PlatformNodePortManager>>,
}

impl Default for NodePortManager {
    /// Build the default NodePort manager through the same path as explicit construction.
    fn default() -> Self {
        Self::new()
    }
}

impl NodePortManager {
    /// Build a nodeport manager using environment configuration for external interfaces.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(AsyncMutex::new(PlatformNodePortManager::new())),
        }
    }

    /// Program sockets with the selected manifests and report each publication separately.
    pub async fn sync_ports(
        &self,
        network_id: Uuid,
        entries: &[NodePortMapping],
        services: &ServiceRegistry,
    ) -> Result<NodePortPublications> {
        let mut guard = self.inner.lock().await;
        guard.sync_ports(network_id, entries, services).await
    }

    /// Share the source addresses that the network controller prepared for this overlay.
    #[cfg(target_os = "linux")]
    pub(crate) async fn set_source_endpoint(
        &self,
        network: Uuid,
        endpoint: Option<SourceEndpoint>,
    ) {
        self.inner
            .lock()
            .await
            .set_source_endpoint(network, endpoint);
    }

    /// Find overlays with at least one backend running low on translated ports.
    #[cfg(target_os = "linux")]
    pub(crate) async fn source_growth_requests(&self) -> Result<std::collections::HashSet<Uuid>> {
        self.inner.lock().await.source_growth_requests()
    }

    /// Publish addresses after Linux can receive replies for them.
    #[cfg(target_os = "linux")]
    pub(crate) async fn publish_source_growth(
        &self,
        network: Uuid,
        endpoint: SourceEndpoint,
        started: std::time::Instant,
    ) -> Result<()> {
        self.inner
            .lock()
            .await
            .publish_source_growth(network, endpoint, started)
            .await
    }

    /// Return the current node-local nodeport runtime status for diagnostics.
    pub async fn status(&self) -> NodePortStatus {
        let guard = self.inner.lock().await;
        guard.status()
    }
}

#[cfg(not(target_os = "linux"))]
struct PlatformNodePortManager;

#[cfg(not(target_os = "linux"))]
impl PlatformNodePortManager {
    /// Create a disabled manager on unsupported platforms so callers can stay portable.
    fn new() -> Self {
        Self
    }

    /// Allow withdrawal on hosts that have no NodePort dataplane to program.
    async fn sync_ports(
        &mut self,
        _network_id: Uuid,
        entries: &[NodePortMapping],
        _services: &ServiceRegistry,
    ) -> Result<NodePortPublications> {
        if !entries.is_empty() {
            anyhow::bail!("nodeport is only available on linux");
        }

        Ok(HashMap::new())
    }

    /// Return a disabled runtime snapshot on unsupported platforms.
    fn status(&self) -> NodePortStatus {
        let capacities = NodePortMapCapacities::from_config();
        NodePortStatus {
            desired_enabled: false,
            state: NodePortRuntimeState::Disabled,
            source_mode: crate::config::nodeport_source_mode(),
            identity_source: None,
            resolved_iface: None,
            resolved_node_ip: None,
            active_networks: 0,
            active_ports: 0,
            active_host_networks: 0,
            vip_capacity: capacities.vip,
            host_capacity: capacities.host,
            flow_capacity: capacities.flow,
            ingress_stats: None,
            ingress_drop_reasons: None,
            egress_stats: None,
            flow_diagnostics: None,
            last_error: Some("nodeport is only available on linux".to_string()),
            stats_error: None,
        }
    }
}

#[cfg(target_os = "linux")]
#[path = "../../crates/mantissa-ebpf/src/nodeport_flow_events.rs"]
mod flow_events;
#[cfg(target_os = "linux")]
#[path = "../../crates/mantissa-ebpf/src/nodeport_flow_keys.rs"]
mod flow_keys;
#[cfg(target_os = "linux")]
#[path = "../../crates/mantissa-ebpf/src/nodeport_socket_key.rs"]
mod nodeport_socket_key;
#[cfg(target_os = "linux")]
#[path = "../../crates/mantissa-ebpf/src/nodeport_source_keys.rs"]
mod nodeport_source_keys;
#[cfg(target_os = "linux")]
mod platform;

#[cfg(target_os = "linux")]
use self::platform::PlatformNodePortManager;

#[cfg(test)]
mod tests;

#[cfg(all(test, target_os = "linux"))]
mod flow_tests;
