use super::{
    NODEPORT_INGRESS_DROP_REASON_COUNT, NodePortFlowDiagnostics, NodePortIdentitySource,
    NodePortIngressDropReasons, NodePortMapCapacities, NodePortMapping, NodePortPacketCounters,
    NodePortProtocol, NodePortPublications, NodePortRuntimeState, NodePortSelector, NodePortStatus,
    configured_node_ip_from_sources, configured_node_ip_source, estimated_flow_evictions,
    flow_events, nodeport_capacity_error, projected_active_networks_after_sync,
    resolve_advertise_ip,
};
use crate::config;
use crate::ip_family::{IpFamily, infer_default_ip_family};
use crate::network::attachment::host_access_host_iface_name;
use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};
use crate::network::wireguard::MANTISSA_WIREGUARD_IFNAME;
use crate::services::ServiceRegistry;
use anyhow::{Context, Result, anyhow};
use aya::Pod;
use aya::maps::{Map, MapData, PerCpuArray};
use aya::programs::ProgramError;
use aya::programs::tc::{
    NlOptions, SchedClassifier, TcAttachOptions, TcAttachType, TcError, qdisc_add_clsact,
    qdisc_detach_program,
};
use aya::{Ebpf, EbpfLoader};
use futures::TryStreamExt;
use libc::if_nametoindex;
use nix::mount::{MsFlags, mount};
use nix::sys::statfs::{BPF_FS_MAGIC, statfs};
use rtnetlink::new_connection;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use uuid::Uuid;

mod public_sockets;
use public_sockets::{PublicSockets, SOCKET_MAP_NAME};
mod port_pools;
use port_pools::{POOL_MAP_NAME, PortPools};
mod flow_reclaim;
use flow_reclaim::{FLOW_CLIENTS_MAP, FLOW_PORTS_MAP, FlowReclaimer};
pub(super) mod source_policies;
use source_policies::{SOURCE_POLICY_MAP_NAME, SourcePolicies, check_selected_manifest};

#[cfg(test)]
mod source_policy_tests;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortKey {
    port: u16,
    proto: u8,
    _pad: u8,
}
unsafe impl Pod for NodePortKey {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortEntry {
    publication_id: u64,
    vip: u32,
    vip_port: u16,
    _pad: u16,
    overlay_ifindex: u32,
    node_ip: u32,
}
unsafe impl Pod for NodePortEntry {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortEntry6 {
    publication_id: u64,
    vip: [u8; 16],
    vip_port: u16,
    _pad: u16,
    overlay_ifindex: u32,
    node_ip: [u8; 16],
}
unsafe impl Pod for NodePortEntry6 {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct NodePortReturnKey {
    pub(super) vip: u32,
    pub(super) vip_port: u16,
    pub(super) proto: u8,
    pub(super) _pad: u8,
}
unsafe impl Pod for NodePortReturnKey {}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub(super) struct NodePortReturnKey6 {
    pub(super) vip: [u8; 16],
    pub(super) vip_port: u16,
    pub(super) proto: u8,
    pub(super) _pad: u8,
}
unsafe impl Pod for NodePortReturnKey6 {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortHost {
    mac: [u8; 6],
    tcp_mss: u16,
    host_ip: u32,
}
unsafe impl Pod for NodePortHost {}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortHost6 {
    mac: [u8; 6],
    tcp_mss: u16,
    host_ip: [u8; 16],
}
unsafe impl Pod for NodePortHost6 {}
unsafe impl Pod for NodePortPacketCounters {}

/// Userspace mirror of the IPv4 flow key layout pinned by the NodePort tc programs.
///
/// The cleanup path iterates pinned flow maps directly, so these fields must stay byte-for-
/// byte aligned with `mantissa_ebpf::lb::Flow4`.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Flow4 {
    src: u32,
    dst: u32,
    src_port: u16,
    dst_port: u16,
    proto: u8,
    pad: u8,
    padding: [u8; 2],
}
unsafe impl Pod for Flow4 {}

/// Userspace mirror of the IPv6 flow key layout pinned by the NodePort tc programs.
///
/// Keeping the key layout local lets the manager clear stale IPv6 flow state without reaching
/// across crate boundaries for userspace-only map iteration code.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Flow6 {
    src: [u8; 16],
    dst: [u8; 16],
    src_port: u16,
    dst_port: u16,
    proto: u8,
    padding: [u8; 3],
}
unsafe impl Pod for Flow6 {}

/// Userspace mirror of the shared conntrack metadata stored next to NodePort flow entries.
///
/// Cleanup logic only needs this to preserve the exact value layout while it looks up pinned
/// NAT entries and filters them by their published selector.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ConntrackMetadata {
    last_seen_ns: u64,
    protocol: u8,
    state: u8,
    flags: u8,
    _pad: [u8; 5],
}
unsafe impl Pod for ConntrackMetadata {}

/// Userspace mirror of one cached IPv4 NodePort NAT entry.
///
/// The manager uses this to distinguish multiple public selectors that intentionally target
/// the same VIP and service port without flushing each other's flow cache entries.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortNat {
    allocation: u64,
    node_ip: u32,
    node_port: u16,
    host_local: u8,
    _pad: u8,
    client_ip: u32,
    client_port: u16,
    _pad2: u16,
    conntrack: ConntrackMetadata,
}
unsafe impl Pod for NodePortNat {}

/// Userspace mirror of one cached IPv6 NodePort NAT entry.
///
/// IPv6 cleanup follows the same exact selector matching rules as IPv4, so it keeps a local
/// map-value mirror instead of branching on ad-hoc byte slices.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NodePortNat6 {
    allocation: u64,
    node_ip: [u8; 16],
    node_port: u16,
    host_local: u8,
    _pad: u8,
    client_ip: [u8; 16],
    client_port: u16,
    _pad2: u16,
    conntrack: ConntrackMetadata,
}
unsafe impl Pod for NodePortNat6 {}

/// Pinned map names for one NodePort address family.
struct NodePortMapNames {
    vip_map: &'static str,
    return_map: &'static str,
    host_map: &'static str,
    forward_map: &'static str,
    reverse_map: &'static str,
}

/// Pinned map names used by the IPv4 NodePort dataplane programs.
const IPV4_MAPS: NodePortMapNames = NodePortMapNames {
    vip_map: "NODEPORT_VIPS",
    return_map: "NODEPORT_RETURNS",
    host_map: "NODEPORT_HOST",
    forward_map: "NODEPORT_FWD",
    reverse_map: "NODEPORT_REV",
};

/// Pinned map names used by the IPv6 NodePort dataplane programs.
const IPV6_MAPS: NodePortMapNames = NodePortMapNames {
    vip_map: "NODEPORT_VIPS_V6",
    return_map: "NODEPORT_RETURNS_V6",
    host_map: "NODEPORT_HOST_V6",
    forward_map: "NODEPORT_FWD_V6",
    reverse_map: "NODEPORT_REV_V6",
};

/// Combined IPv4 and TCP header size used when deriving a safe MSS clamp.
const IPV4_TCP_HEADER_BYTES: u32 = 40;
/// Combined IPv6 and TCP header size used when deriving a safe MSS clamp.
const IPV6_TCP_HEADER_BYTES: u32 = 60;

/// Address family selector shared by interface discovery and map programming helpers.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum NodePortIpFamily {
    Ipv4,
    Ipv6,
}

impl NodePortIpFamily {
    /// Return the map family that matches one concrete IP address.
    fn from_ip(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(_) => Self::Ipv4,
            IpAddr::V6(_) => Self::Ipv6,
        }
    }

    /// Render a stable address-family label for diagnostics and operator guidance.
    fn label(self) -> &'static str {
        match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        }
    }
}

impl NodePortSelector {
    /// Encode the port in wire order so the ingress program can match the packet's bytes.
    fn map_key(self) -> NodePortKey {
        NodePortKey {
            port: self.port.to_be(),
            proto: self.protocol.number(),
            _pad: 0,
        }
    }
}

/// Fully resolved dataplane mapping programmed for one public selector on one refresh tick.
///
/// Keeping the resolved VIP, target port, external node IP, and overlay attachment together
/// lets the manager detect when one selector changed meaningfully enough that stale flow state
/// must be purged before fresh traffic can reuse the old cache entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct NodePortPublishedMapping {
    vip: IpAddr,
    vip_port: u16,
    node_ip: IpAddr,
    overlay_ifindex: u32,
    service_id: Uuid,
    publication_id: u64,
}

impl NodePortPublishedMapping {
    /// Capture one resolved NodePort dataplane mapping after family-specific identity
    /// selection completed.
    pub(super) fn new(vip: IpAddr, vip_port: u16, node_ip: IpAddr, overlay_ifindex: u32) -> Self {
        Self {
            vip,
            vip_port,
            node_ip,
            overlay_ifindex,
            service_id: Uuid::nil(),
            publication_id: 0,
        }
    }
}

/// Return the previously programmed selector mappings that need flow cleanup on this sync.
///
/// A selector becomes stale when it disappears entirely or when its resolved dataplane target
/// changes in any way that would make the old cached translation incorrect for future packets.
pub(super) fn stale_nodeport_mappings(
    previous: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    desired: &HashMap<NodePortSelector, NodePortPublishedMapping>,
) -> Vec<(NodePortSelector, NodePortPublishedMapping)> {
    previous
        .iter()
        .filter_map(|(selector, existing)| match desired.get(selector) {
            Some(next) if next == existing => None,
            _ => Some((*selector, *existing)),
        })
        .collect()
}

/// Return the overlay host-access ifindices that are no longer referenced after one sync.
///
/// NodePort host maps are keyed by overlay ifindex, so removing stale indices prevents a dead
/// host-access attachment from continuing to advertise a routable SNAT source.
pub(super) fn stale_overlay_ifindices(
    previous: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    desired: &HashMap<NodePortSelector, NodePortPublishedMapping>,
) -> Vec<u32> {
    let previous_indices: HashSet<u32> = previous
        .values()
        .map(|mapping| mapping.overlay_ifindex)
        .collect();
    let desired_indices: HashSet<u32> = desired
        .values()
        .map(|mapping| mapping.overlay_ifindex)
        .collect();
    previous_indices
        .difference(&desired_indices)
        .copied()
        .collect()
}

/// Return the published VIP/service-port tuples that should count as real NodePort return-path
/// candidates for one sync snapshot.
///
/// The tc egress hook is attached to both the external interface and every host-access
/// interface, so it sees unrelated traffic as well as real NodePort replies. Keeping one
/// family-specific candidate set in bpffs lets the dataplane distinguish "ordinary traffic
/// that passed through the hook" from "published return packet missing conntrack state"
/// without scanning the publication map by value at packet time.
pub(super) fn nodeport_return_keys(
    mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
) -> (HashSet<NodePortReturnKey>, HashSet<NodePortReturnKey6>) {
    let mut ipv4 = HashSet::new();
    let mut ipv6 = HashSet::new();

    for (selector, mapping) in mappings {
        match mapping.vip {
            IpAddr::V4(vip) => {
                ipv4.insert(NodePortReturnKey {
                    vip: u32::from_ne_bytes(vip.octets()),
                    vip_port: mapping.vip_port.to_be(),
                    proto: selector.protocol.number(),
                    _pad: 0,
                });
            }
            IpAddr::V6(vip) => {
                ipv6.insert(NodePortReturnKey6 {
                    vip: vip.octets(),
                    vip_port: mapping.vip_port.to_be(),
                    proto: selector.protocol.number(),
                    _pad: 0,
                });
            }
        }
    }

    (ipv4, ipv6)
}

/// Open NodePort's pinned BPF maps and provide family-aware programming operations.
///
/// The raw tc programs keep IPv4 and IPv6 state in separate maps. This helper keeps that split
/// close to the map operations so `sync_ports` can stay focused on sync ordering instead of
/// interleaving publication logic for both families.
struct NodePortPinnedMaps {
    base: PathBuf,
    ipv4_vip_map: MapData,
    ipv6_vip_map: MapData,
    ipv4_return_map: MapData,
    ipv6_return_map: MapData,
    ipv4_host_map: MapData,
    ipv6_host_map: MapData,
}

impl NodePortPinnedMaps {
    /// Open all maps required for one NodePort sync while preserving their owning file handles.
    fn open() -> Result<Self> {
        let base = map_pin_dir()?;
        Ok(Self {
            ipv4_vip_map: open_map(&base, IPV4_MAPS.vip_map).context("open NODEPORT_VIPS map")?,
            ipv6_vip_map: open_map(&base, IPV6_MAPS.vip_map)
                .context("open NODEPORT_VIPS_V6 map")?,
            ipv4_return_map: open_map(&base, IPV4_MAPS.return_map)
                .context("open NODEPORT_RETURNS map")?,
            ipv6_return_map: open_map(&base, IPV6_MAPS.return_map)
                .context("open NODEPORT_RETURNS_V6 map")?,
            ipv4_host_map: open_map(&base, IPV4_MAPS.host_map).context("open NODEPORT_HOST map")?,
            ipv6_host_map: open_map(&base, IPV6_MAPS.host_map)
                .context("open NODEPORT_HOST_V6 map")?,
            base,
        })
    }

    /// Return the underlying file descriptor for one pinned map.
    fn fd(map: &MapData) -> RawFd {
        map.fd().as_fd().as_raw_fd()
    }

    /// Remove selectors and flow state that disappeared or changed during this sync.
    fn remove_stale_public_state(
        &self,
        stale_mappings: &[(NodePortSelector, NodePortPublishedMapping)],
        previous_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        desired_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<u64> {
        let (previous_return_keys_v4, previous_return_keys_v6) =
            nodeport_return_keys(previous_mappings);
        let (desired_return_keys_v4, desired_return_keys_v6) =
            nodeport_return_keys(desired_mappings);

        for (selector, _) in stale_mappings {
            self.delete_public_selector_from_all_families(*selector)?;
        }
        self.delete_removed_return_keys(
            &previous_return_keys_v4,
            &desired_return_keys_v4,
            &previous_return_keys_v6,
            &desired_return_keys_v6,
        );

        clear_stale_nodeport_flows(&self.base, stale_mappings).context("clear stale nodeport flows")
    }

    /// Delete one public selector from both family publication maps before flow cleanup runs.
    fn delete_public_selector_from_all_families(&self, selector: NodePortSelector) -> Result<()> {
        let key = selector.map_key();
        delete_elem(Self::fd(&self.ipv4_vip_map), &key)
            .context("withdraw IPv4 NodePort selector")?;
        delete_elem(Self::fd(&self.ipv6_vip_map), &key).context("withdraw IPv6 NodePort selector")
    }

    /// Drop return-path candidates that are no longer part of the desired publication set.
    fn delete_removed_return_keys(
        &self,
        previous_v4: &HashSet<NodePortReturnKey>,
        desired_v4: &HashSet<NodePortReturnKey>,
        previous_v6: &HashSet<NodePortReturnKey6>,
        desired_v6: &HashSet<NodePortReturnKey6>,
    ) {
        for key in previous_v4.difference(desired_v4) {
            let _ = delete_elem(Self::fd(&self.ipv4_return_map), key);
        }
        for key in previous_v6.difference(desired_v6) {
            let _ = delete_elem(Self::fd(&self.ipv6_return_map), key);
        }
    }

    /// Program the host-access map entries required by the current publication families.
    async fn sync_host_entries(
        &self,
        network_id: Uuid,
        previous_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        desired_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<()> {
        if let Some(mapping) = desired_mappings.values().next() {
            self.program_current_host_entries(
                network_id,
                mapping.overlay_ifindex,
                desired_mappings,
            )
            .await?;
        }

        for stale_ifindex in stale_overlay_ifindices(previous_mappings, desired_mappings) {
            self.delete_host_entry_from_all_families(stale_ifindex);
        }

        Ok(())
    }

    /// Program the host-access entry for each family requested by the current mappings.
    async fn program_current_host_entries(
        &self,
        network_id: Uuid,
        overlay_ifindex: u32,
        mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<()> {
        let host_mac = host_access_mac(network_id).await?;
        let host_mtu = host_access_mtu(network_id).await?;
        let mut programmed_ipv4_host = false;
        let mut programmed_ipv6_host = false;

        let families = mappings
            .values()
            .map(|mapping| NodePortIpFamily::from_ip(mapping.vip))
            .collect::<HashSet<_>>();
        for family in families {
            let host_ip = host_access_ip(network_id, family).await?;
            let tcp_mss = tcp_mss_for_family(host_mtu, family).with_context(|| {
                format!("derive {family:?} NodePort TCP MSS from host-access MTU {host_mtu}")
            })?;

            match host_ip {
                IpAddr::V4(host_ip) => {
                    self.program_ipv4_host_entry(overlay_ifindex, host_mac, tcp_mss, host_ip)?;
                    programmed_ipv4_host = true;
                }
                IpAddr::V6(host_ip) => {
                    self.program_ipv6_host_entry(overlay_ifindex, host_mac, tcp_mss, host_ip)?;
                    programmed_ipv6_host = true;
                }
            }
        }

        if !programmed_ipv4_host {
            let _ = delete_elem(Self::fd(&self.ipv4_host_map), &overlay_ifindex);
        }
        if !programmed_ipv6_host {
            let _ = delete_elem(Self::fd(&self.ipv6_host_map), &overlay_ifindex);
        }

        Ok(())
    }

    /// Program one IPv4 host-access SNAT entry.
    fn program_ipv4_host_entry(
        &self,
        overlay_ifindex: u32,
        host_mac: [u8; 6],
        tcp_mss: u16,
        host_ip: std::net::Ipv4Addr,
    ) -> Result<()> {
        let value = NodePortHost {
            mac: host_mac,
            tcp_mss,
            host_ip: u32::from_ne_bytes(host_ip.octets()),
        };
        update_elem(Self::fd(&self.ipv4_host_map), &overlay_ifindex, &value)
            .context("program IPv4 nodeport host attachment")
    }

    /// Program one IPv6 host-access SNAT entry.
    fn program_ipv6_host_entry(
        &self,
        overlay_ifindex: u32,
        host_mac: [u8; 6],
        tcp_mss: u16,
        host_ip: std::net::Ipv6Addr,
    ) -> Result<()> {
        let value = NodePortHost6 {
            mac: host_mac,
            tcp_mss,
            host_ip: host_ip.octets(),
        };
        update_elem(Self::fd(&self.ipv6_host_map), &overlay_ifindex, &value)
            .context("program IPv6 nodeport host attachment")
    }

    /// Remove a host-access ifindex from both family maps when it is no longer referenced.
    fn delete_host_entry_from_all_families(&self, overlay_ifindex: u32) {
        let _ = delete_elem(Self::fd(&self.ipv4_host_map), &overlay_ifindex);
        let _ = delete_elem(Self::fd(&self.ipv6_host_map), &overlay_ifindex);
    }

    /// Program the return-path candidate maps for the desired publication set.
    fn program_return_keys(
        &self,
        desired_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<()> {
        let (desired_return_keys_v4, desired_return_keys_v6) =
            nodeport_return_keys(desired_mappings);

        for key in &desired_return_keys_v4 {
            update_elem(Self::fd(&self.ipv4_return_map), key, &1u8)
                .context("program IPv4 nodeport return candidate")?;
        }
        for key in &desired_return_keys_v6 {
            update_elem(Self::fd(&self.ipv6_return_map), key, &1u8)
                .context("program IPv6 nodeport return candidate")?;
        }

        Ok(())
    }

    /// Program every desired public selector into the matching family map.
    fn program_public_mappings(
        &self,
        desired_mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<()> {
        for (selector, mapping) in desired_mappings {
            self.program_public_mapping(*selector, *mapping)?;
        }
        Ok(())
    }

    /// Program one public selector and clear the opposite-family selector if it existed.
    fn program_public_mapping(
        &self,
        selector: NodePortSelector,
        mapping: NodePortPublishedMapping,
    ) -> Result<()> {
        let key = selector.map_key();
        match (mapping.vip, mapping.node_ip) {
            (IpAddr::V4(vip), IpAddr::V4(node_ip)) => {
                let value = NodePortEntry {
                    publication_id: mapping.publication_id,
                    vip: u32::from_ne_bytes(vip.octets()),
                    vip_port: mapping.vip_port.to_be(),
                    _pad: 0,
                    overlay_ifindex: mapping.overlay_ifindex,
                    node_ip: u32::from_ne_bytes(node_ip.octets()),
                };
                update_elem(Self::fd(&self.ipv4_vip_map), &key, &value)
                    .with_context(|| format!("program IPv4 nodeport {}", selector.port))?;
                let _ = delete_elem(Self::fd(&self.ipv6_vip_map), &key);
                Ok(())
            }
            (IpAddr::V6(vip), IpAddr::V6(node_ip)) => {
                let value = NodePortEntry6 {
                    publication_id: mapping.publication_id,
                    vip: vip.octets(),
                    vip_port: mapping.vip_port.to_be(),
                    _pad: 0,
                    overlay_ifindex: mapping.overlay_ifindex,
                    node_ip: node_ip.octets(),
                };
                update_elem(Self::fd(&self.ipv6_vip_map), &key, &value)
                    .with_context(|| format!("program IPv6 nodeport {}", selector.port))?;
                let _ = delete_elem(Self::fd(&self.ipv4_vip_map), &key);
                Ok(())
            }
            (vip, node_ip) => Err(anyhow!(
                "nodeport resolved an invalid {} publication identity {node_ip} for VIP {vip}; configure network.nodeport.ip explicitly for the correct family",
                NodePortIpFamily::from_ip(node_ip).label(),
            )),
        }
    }
}

struct NodePortAttachment {
    ingress: Ebpf,
    reply: Ebpf,
    public_sockets: PublicSockets,
    source_policies: SourcePolicies,
    port_pools: PortPools,
    flow_reclaimer: FlowReclaimer,
}

/// Linux implementation that loads nodeport tc programs and keeps their maps synchronized.
pub(super) struct PlatformNodePortManager {
    desired_enabled: bool,
    source_mode: config::NodePortSourceMode,
    configured_iface: Option<String>,
    configured_node_ip: Option<IpAddr>,
    configured_advertise_addr: Option<String>,
    identity_source: Option<NodePortIdentitySource>,
    iface: Option<String>,
    node_ip: Option<IpAddr>,
    attached_iface: Option<String>,
    attached_node_ip: Option<IpAddr>,
    attachment: Option<NodePortAttachment>,
    next_publication_id: u64,
    restart_port_deadline: Option<Instant>,
    ports_by_network: HashMap<Uuid, HashMap<NodePortSelector, NodePortPublishedMapping>>,
    port_owner: HashMap<NodePortSelector, Uuid>,
    host_ingress_attached: HashSet<Uuid>,
    host_ingress_ifindex: HashMap<Uuid, u32>,
    capacities: NodePortMapCapacities,
    userspace_flow_clears: u64,
    runtime_state: NodePortRuntimeState,
    last_error: Option<String>,
}

impl PlatformNodePortManager {
    /// Capture nodeport configuration from the global config for later attachment.
    pub(super) fn new() -> Self {
        let source_mode = config::nodeport_source_mode();
        let configured_iface = config::nodeport_iface();
        let configured_node_ip = config::nodeport_ip();
        let configured_advertise_addr = config::advertise_addr();
        let capacities = NodePortMapCapacities::from_config();
        let mut desired_enabled = config::nodeport_enabled();
        let initial_error = if desired_enabled
            && source_mode != config::NodePortSourceMode::SnatHostAccess
        {
            debug!(
                target: "network",
                source_mode = %source_mode,
                "nodeport disabled because the configured source mode is not implemented"
            );
            desired_enabled = false;
            Some(format!(
                "nodeport disabled because network.nodeport.source_mode '{}' is not supported yet",
                source_mode
            ))
        } else if desired_enabled && !config::bpf_attach_enabled() {
            debug!(
                target: "network",
                "nodeport disabled because bpf attachment is disabled"
            );
            desired_enabled = false;
            Some("nodeport disabled because bpf attachment is disabled".to_string())
        } else {
            None
        };

        let mut manager = Self {
            desired_enabled,
            source_mode,
            configured_iface: configured_iface.clone(),
            configured_node_ip,
            configured_advertise_addr,
            identity_source: None,
            iface: configured_iface,
            node_ip: configured_node_ip,
            attached_iface: None,
            attached_node_ip: None,
            attachment: None,
            next_publication_id: 1,
            restart_port_deadline: None,
            ports_by_network: HashMap::new(),
            port_owner: HashMap::new(),
            host_ingress_attached: HashSet::new(),
            host_ingress_ifindex: HashMap::new(),
            capacities,
            userspace_flow_clears: 0,
            runtime_state: if desired_enabled {
                NodePortRuntimeState::Pending
            } else {
                NodePortRuntimeState::Disabled
            },
            last_error: None,
        };

        manager.set_runtime_status(
            manager.runtime_state,
            initial_error,
            "nodeport runtime initialized",
        );
        manager
    }

    /// Reconcile one network's public sockets with discovery. Withdraw obsolete selectors
    /// before retiring their flows, then install the return path, reservations, and source
    /// rules before publishing the new selectors.
    pub(super) async fn sync_ports(
        &mut self,
        network_id: Uuid,
        entries: &[NodePortMapping],
        services: &ServiceRegistry,
    ) -> Result<NodePortPublications> {
        if !self.desired_enabled {
            self.set_runtime_status(
                NodePortRuntimeState::Disabled,
                self.last_error.clone(),
                "nodeport runtime disabled",
            );
            if entries.is_empty() {
                return Ok(HashMap::new());
            }

            let message = self
                .last_error
                .as_deref()
                .unwrap_or("nodeport runtime disabled");
            return Err(anyhow!("{message}"));
        }
        let previous_mappings = self
            .ports_by_network
            .get(&network_id)
            .cloned()
            .unwrap_or_default();

        let mut publications = HashMap::with_capacity(entries.len());
        let mut requested = self.collect_desired_ports(network_id, entries, &mut publications);

        if self.attachment.is_none() && !requested.is_empty() {
            // Discovery may have queued this request before the service was removed. Check
            // before attaching so the old request cannot turn an idle runtime into a failure
            // while it waits for the released source ports to become reusable.
            requested.retain(|selector, entry| {
                match check_selected_manifest(services, &entry.manifest) {
                    Ok(()) => true,
                    Err(error) => {
                        publications.insert(*selector, Err(format!("{error:#}")));
                        false
                    }
                }
            });
            if requested.is_empty() && previous_mappings.is_empty() {
                return Ok(publications);
            }
        }

        self.limit_new_publications(&previous_mappings, &mut requested, &mut publications);
        if requested.is_empty() && previous_mappings.is_empty() {
            self.report_publication_errors(&publications);
            return Ok(publications);
        }

        // Withdrawal must work from the existing maps even if the public address is gone.
        let mut desired_mappings = if requested.is_empty() {
            HashMap::new()
        } else {
            self.prepare_publication(network_id).await?;
            let overlay_index = overlay_ifindex(network_id)?;
            self.resolve_publications(&requested, overlay_index, &mut publications)
                .await
        };
        let maps = NodePortPinnedMaps::open()?;
        self.assign_publication_ids(&previous_mappings, &mut desired_mappings)?;
        let mut socket_update = match self.attachment.as_mut() {
            Some(attachment) => {
                attachment.flow_reclaimer.reap(&attachment.ingress)?;
                attachment.port_pools.reap()?;
                let update = attachment.public_sockets.stage(
                    network_id,
                    &mut desired_mappings,
                    &mut publications,
                );
                Some((attachment, update))
            }
            None if !desired_mappings.is_empty() => {
                return Err(anyhow!("missing NodePort ingress attachment"));
            }
            None => None,
        };

        // Stop admitting packets under the old publication before retiring its flow ownership.
        let stale_mappings = stale_nodeport_mappings(&previous_mappings, &desired_mappings);
        if let Some((attachment, _)) = &mut socket_update {
            for (selector, mapping) in &stale_mappings {
                attachment
                    .source_policies
                    .remove(*selector, mapping.node_ip)?;
            }
        }

        let cleared_pairs =
            maps.remove_stale_public_state(&stale_mappings, &previous_mappings, &desired_mappings)?;
        self.userspace_flow_clears = self.userspace_flow_clears.saturating_add(cleared_pairs);

        if let Some((attachment, _)) = &mut socket_update {
            let withdrawn = stale_mappings
                .iter()
                .map(|(_, mapping)| mapping.publication_id)
                .collect();
            attachment
                .flow_reclaimer
                .withdraw(&attachment.ingress, &withdrawn)?;
            for ifindex in stale_overlay_ifindices(&previous_mappings, &desired_mappings) {
                attachment.port_pools.withdraw(ifindex);
            }
            attachment
                .port_pools
                .prepare(
                    network_id,
                    &desired_mappings,
                    &mut attachment.public_sockets,
                )
                .await?;
        }

        maps.sync_host_entries(network_id, &previous_mappings, &desired_mappings)
            .await?;
        maps.program_return_keys(&desired_mappings)?;

        if let Some((attachment, update)) = &mut socket_update {
            attachment.public_sockets.install(update)?;
            let sources = &mut attachment.source_policies;
            let host_access = host_access_host_iface_name(network_id);
            let mut forwarding_errors = HashMap::new();

            for (&selector, entry) in &requested {
                let Some(mapping) = desired_mappings.get(&selector) else {
                    continue;
                };

                // Sockets in the same family share the reply interface. Read its setting
                // once per refresh, so a change takes effect without reinstalling the hooks.
                let forwarding_error = if entry.manifest.source_cidrs.is_empty() {
                    None
                } else {
                    let family = NodePortIpFamily::from_ip(mapping.node_ip);
                    forwarding_errors
                        .entry(family)
                        .or_insert_with(|| {
                            check_host_forwarding(&host_access, family)
                                .err()
                                .map(|error| format!("{error:#}"))
                        })
                        .as_deref()
                };

                let result = match sources.install(
                    selector,
                    mapping.node_ip,
                    &entry.manifest,
                    services,
                    forwarding_error,
                ) {
                    Ok(publication) => Ok(publication),
                    Err(error) => {
                        sources.remove(selector, mapping.node_ip)?;
                        let address = std::net::SocketAddr::new(mapping.node_ip, selector.port);
                        Err(format!(
                            "apply NodePort {} source rule for {address}: {error:#}",
                            selector.protocol
                        ))
                    }
                };
                publications.insert(selector, result);
            }
        }

        // Requests can reach the backend as soon as the public selector is visible. By now
        // the reply hook has the host address, source ports, and policy it needs to handle them.
        if let Err(err) = maps.program_public_mappings(&desired_mappings) {
            for (selector, mapping) in &desired_mappings {
                if let Some((attachment, _)) = &mut socket_update
                    && let Err(error) = attachment
                        .source_policies
                        .remove(*selector, mapping.node_ip)
                {
                    warn!(target: "network", "failed to revoke NodePort source rule: {error:#}");
                }

                if let Err(withdraw_error) =
                    maps.delete_public_selector_from_all_families(*selector)
                {
                    warn!(target: "network", "failed to withdraw NodePort selector: {withdraw_error:#}");
                }
            }
            self.degrade_runtime(err.to_string(), "nodeport runtime degraded");
            return Err(err);
        }

        if let Some((attachment, update)) = socket_update {
            attachment
                .public_sockets
                .commit(network_id, &desired_mappings, update);
        }

        for selector in desired_mappings.keys() {
            self.port_owner.insert(*selector, network_id);
        }

        for selector in previous_mappings.keys() {
            if !desired_mappings.contains_key(selector) {
                self.port_owner.remove(selector);
            }
        }
        if desired_mappings.is_empty() {
            self.ports_by_network.remove(&network_id);
            self.host_ingress_attached.remove(&network_id);
            self.host_ingress_ifindex.remove(&network_id);
        } else {
            self.ports_by_network.insert(network_id, desired_mappings);
        }
        if self.port_owner.is_empty() {
            self.detach_if_idle().await?;
        }

        if !self.report_publication_errors(&publications) && self.attachment.is_some() {
            self.set_runtime_status(NodePortRuntimeState::Ready, None, "nodeport runtime ready");
        }
        Ok(publications)
    }

    /// Preserve the publication ID when a refresh leaves the mapping intact, so existing
    /// flows keep working. Assign a new ID for a changed mapping so it cannot inherit replies
    /// from the previous publication on the same public port.
    fn assign_publication_ids(
        &mut self,
        previous: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        desired: &mut HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<()> {
        for (selector, mapping) in desired {
            if let Some(old) = previous.get(selector) {
                mapping.publication_id = old.publication_id;
                if *mapping == *old {
                    continue;
                }
            }
            mapping.publication_id = self.next_publication_id;
            self.next_publication_id = self
                .next_publication_id
                .checked_add(1)
                .context("NodePort publication identifier exhausted")?;
        }
        Ok(())
    }

    /// Report the first socket error in port order so repeated refreshes log the same result.
    fn report_publication_errors(&mut self, publications: &NodePortPublications) -> bool {
        let first_error = publications
            .iter()
            .filter_map(|(selector, result)| {
                let error = match result {
                    Ok(publication) => publication.external_access_error.as_deref(),
                    Err(error) => Some(error.as_str()),
                };
                error.map(|error| (selector, error))
            })
            .min_by_key(|(selector, _)| (selector.port, selector.protocol.number()));
        let Some((_, error)) = first_error else {
            return false;
        };

        self.degrade_runtime(error, "nodeport publication degraded");
        true
    }

    /// Prepare the public and host-access packet hooks before offering a service socket.
    /// During a port reuse delay, leave the runtime pending so discovery can try again.
    async fn prepare_publication(&mut self, network_id: Uuid) -> Result<()> {
        if !self.ensure_runtime_capable().await? {
            let message = self
                .last_error
                .as_deref()
                .unwrap_or("nodeport runtime preflight failed");
            return Err(anyhow!("{message}"));
        }

        match self.ensure_attached().await {
            Ok(true) => {}
            Ok(false) => {
                let message = "waiting before reusing translated NodePort ports after detach";
                self.set_runtime_status(NodePortRuntimeState::Pending, None, message);
                return Err(anyhow!(message));
            }
            Err(err) => {
                let message = format!("nodeport attach failed: {err:#}");
                self.degrade_runtime(message.clone(), "nodeport runtime degraded");
                return Err(anyhow!("{message}"));
            }
        }

        if let Err(err) = self.ensure_host_ingress(network_id).await {
            let message =
                format!("nodeport host-access attach failed for network {network_id}: {err:#}");
            self.degrade_runtime(message.clone(), "nodeport runtime degraded");
            return Err(anyhow!("{message}"));
        }

        Ok(())
    }

    /// Reject duplicate claims and ports owned by another network without blocking other sockets.
    fn collect_desired_ports<'a>(
        &self,
        network_id: Uuid,
        entries: &'a [NodePortMapping],
        publications: &mut NodePortPublications,
    ) -> HashMap<NodePortSelector, &'a NodePortMapping> {
        let mut requested = HashMap::with_capacity(entries.len());
        for entry in entries {
            let selector = NodePortSelector::new(entry.port, entry.protocol);
            if publications.contains_key(&selector) {
                continue;
            }

            if let Some(owner) = self.port_owner.get(&selector)
                && *owner != network_id
            {
                publications.insert(
                    selector,
                    Err(format!(
                        "nodeport {} {} is already owned by network {owner}",
                        entry.port, entry.protocol
                    )),
                );
                continue;
            }

            if requested.insert(selector, entry).is_some() {
                requested.remove(&selector);
                publications.insert(
                    selector,
                    Err(format!(
                        "nodeport {} {} is declared more than once for network {network_id}",
                        entry.port, entry.protocol
                    )),
                );
            }
        }

        requested
    }

    /// Resolve the address for each requested socket so one unavailable family can be omitted.
    async fn resolve_publications(
        &self,
        requested: &HashMap<NodePortSelector, &NodePortMapping>,
        overlay_ifindex: u32,
        publications: &mut NodePortPublications,
    ) -> HashMap<NodePortSelector, NodePortPublishedMapping> {
        let mut resolved_node_ips = HashMap::new();
        let mut desired = HashMap::with_capacity(requested.len());
        for (&selector, entry) in requested {
            let family = NodePortIpFamily::from_ip(entry.vip);

            let resolved_address = match resolved_node_ips.entry(family) {
                Entry::Occupied(address) => address.into_mut(),
                Entry::Vacant(address) => {
                    let result = self.resolve_public_node_ip_for_family(family).await;
                    address.insert(result.map_err(|error| format!("{error:#}")))
                }
            };

            let node_ip = match resolved_address {
                Ok(node_ip) => *node_ip,
                Err(error) => {
                    publications.insert(selector, Err(error.clone()));
                    continue;
                }
            };
            let mut mapping =
                NodePortPublishedMapping::new(entry.vip, entry.vip_port, node_ip, overlay_ifindex);
            mapping.service_id = entry.manifest.service_id;
            desired.insert(selector, mapping);
        }
        desired
    }

    /// Fit new sockets into the available map slots. Existing sockets must still reach the
    /// rule update and withdrawal steps, where a manifest can revoke external access.
    fn limit_new_publications(
        &self,
        previous: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        requested: &mut HashMap<NodePortSelector, &NodePortMapping>,
        publications: &mut NodePortPublications,
    ) {
        let other_ports = self.port_owner.len() - previous.len();
        let projected_active_ports = other_ports + requested.len();
        let projected_active_networks = projected_active_networks_after_sync(
            self.ports_by_network.len(),
            !previous.is_empty(),
            !requested.is_empty(),
        );
        let Some(error) = nodeport_capacity_error(
            projected_active_ports,
            projected_active_networks,
            self.capacities,
        ) else {
            return;
        };

        let mut new_selectors: Vec<_> = requested
            .keys()
            .filter(|selector| !previous.contains_key(selector))
            .copied()
            .collect();
        let retained_ports = requested.len() - new_selectors.len();
        let available_slots = if projected_active_networks > self.capacities.host {
            0
        } else {
            self.capacities
                .vip
                .saturating_sub(other_ports + retained_ports)
        };

        // Count slots freed by withdrawals and pick new sockets in port order so a full
        // network gets the same result regardless of the order discovery supplies them.
        new_selectors.sort_unstable_by_key(|selector| (selector.port, selector.protocol.number()));
        for selector in new_selectors.into_iter().skip(available_slots) {
            requested.remove(&selector);
            publications.insert(selector, Err(error.clone()));
        }
    }

    /// Return the current runtime snapshot for diagnostics and future status plumbing.
    pub(super) fn status(&self) -> NodePortStatus {
        let mut status = self.status_snapshot();
        if self.attachment.is_none() {
            return status;
        }

        match self.read_dataplane_counters() {
            Ok((ingress, egress)) => {
                status.ingress_stats = Some(ingress);
                status.egress_stats = Some(egress);
            }
            Err(err) => {
                status.stats_error = Some(err.to_string());
                return status;
            }
        }

        match self.read_ingress_drop_reasons() {
            Ok(reasons) => {
                status.ingress_drop_reasons = Some(reasons);
            }
            Err(err) => {
                status.stats_error = Some(err.to_string());
                return status;
            }
        }

        match self.read_flow_diagnostics() {
            Ok(diagnostics) => {
                status.flow_diagnostics = Some(diagnostics);
            }
            Err(err) => {
                status.stats_error = Some(err.to_string());
            }
        }

        status
    }

    /// Build one status snapshot from the manager's current resolved identity and state.
    fn status_snapshot(&self) -> NodePortStatus {
        let active_networks = self
            .ports_by_network
            .values()
            .filter(|ports| !ports.is_empty())
            .count();
        NodePortStatus {
            desired_enabled: self.desired_enabled,
            state: self.runtime_state,
            source_mode: self.source_mode,
            identity_source: self.identity_source,
            resolved_iface: self.iface.clone(),
            resolved_node_ip: self.node_ip,
            active_networks,
            active_ports: self.port_owner.len(),
            active_host_networks: self.host_ingress_attached.len(),
            vip_capacity: self.capacities.vip,
            host_capacity: self.capacities.host,
            flow_capacity: self.capacities.flow,
            ingress_stats: None,
            ingress_drop_reasons: None,
            egress_stats: None,
            flow_diagnostics: None,
            last_error: self.last_error.clone(),
            stats_error: None,
        }
    }

    /// Read and aggregate the matched ingress and egress NodePort packet counters from the pinned stats maps.
    fn read_dataplane_counters(&self) -> Result<(NodePortPacketCounters, NodePortPacketCounters)> {
        Ok((
            read_counter_map("NODEPORT_TC_INGRESS_STATS")?,
            read_counter_map("NODEPORT_TC_EGRESS_STATS")?,
        ))
    }

    /// Read the per-reason ingress drop counters from the pinned NodePort diagnostics map.
    fn read_ingress_drop_reasons(&self) -> Result<NodePortIngressDropReasons> {
        let values = read_u64_percpu_array(
            "NODEPORT_TC_INGRESS_DROP_REASONS",
            NODEPORT_INGRESS_DROP_REASON_COUNT,
        )?;
        Ok(NodePortIngressDropReasons {
            invalid_ipv4_headers: values[0],
            invalid_l4_headers: values[1],
            missing_host_entries: values[2],
            nat_insert_failures: values[3],
            rewrite_failures: values[4],
            fragmented_ipv4_packets: values[5],
        })
    }

    /// Read the shared NodePort flow diagnostics and derive an eviction estimate from current
    /// forward-map occupancy plus cumulative lifecycle counters.
    ///
    /// The return-path hook also sees ordinary traffic on the external and host-access
    /// interfaces, so the diagnostics distinguish candidate reverse misses from packets that
    /// simply bypassed NodePort accounting on those shared hooks.
    fn read_flow_diagnostics(&self) -> Result<NodePortFlowDiagnostics> {
        let values = read_u64_percpu_array("NODEPORT_TC_FLOW_EVENTS", flow_events::COUNT as usize)?;
        let ipv4_flow_pairs = count_pinned_map_entries::<Flow4>(IPV4_MAPS.forward_map)?;
        let ipv6_flow_pairs = count_pinned_map_entries::<Flow6>(IPV6_MAPS.forward_map)?;
        let flow_creates = values[flow_events::CREATE as usize];
        let flow_clears =
            values[flow_events::CLEAR as usize].saturating_add(self.userspace_flow_clears);

        Ok(NodePortFlowDiagnostics {
            ipv4_flow_pairs,
            ipv6_flow_pairs,
            flow_creates,
            flow_clears,
            estimated_flow_evictions: estimated_flow_evictions(
                flow_creates,
                flow_clears,
                ipv4_flow_pairs,
                ipv6_flow_pairs,
            ),
            reverse_misses: values[flow_events::REVERSE_MISS as usize],
            invalid_conntrack_transitions: values[flow_events::INVALID_TRANSITION as usize],
            return_path_bypass_packets: values[flow_events::RETURN_BYPASS as usize],
            source_policy_drops: values[flow_events::SOURCE_POLICY_DROP as usize],
        })
    }

    /// Record one runtime state transition and log it only when the visible snapshot changed.
    fn set_runtime_status(
        &mut self,
        state: NodePortRuntimeState,
        last_error: Option<String>,
        message: &'static str,
    ) {
        let previous = self.status_snapshot();
        self.runtime_state = state;
        self.last_error = last_error;
        let current = self.status_snapshot();
        if current == previous {
            return;
        }

        match current.state {
            NodePortRuntimeState::Disabled | NodePortRuntimeState::Pending => {
                debug!(
                    target: "network",
                    desired_enabled = current.desired_enabled,
                    state = ?current.state,
                    identity_source = ?current.identity_source,
                    iface = ?current.resolved_iface,
                    node_ip = ?current.resolved_node_ip,
                    last_error = ?current.last_error,
                    active_networks = current.active_networks,
                    active_ports = current.active_ports,
                    "{message}"
                );
            }
            NodePortRuntimeState::Ready => {
                info!(
                    target: "network",
                    desired_enabled = current.desired_enabled,
                    state = ?current.state,
                    identity_source = ?current.identity_source,
                    iface = ?current.resolved_iface,
                    node_ip = ?current.resolved_node_ip,
                    active_networks = current.active_networks,
                    active_ports = current.active_ports,
                    "{message}"
                );
            }
            NodePortRuntimeState::Degraded => {
                warn!(
                    target: "network",
                    desired_enabled = current.desired_enabled,
                    state = ?current.state,
                    identity_source = ?current.identity_source,
                    iface = ?current.resolved_iface,
                    node_ip = ?current.resolved_node_ip,
                    last_error = ?current.last_error,
                    active_networks = current.active_networks,
                    active_ports = current.active_ports,
                    "{message}"
                );
            }
        }
    }

    /// Record one runtime degradation while preserving the current desired config and identity.
    fn degrade_runtime(&mut self, error: impl Into<String>, message: &'static str) {
        self.set_runtime_status(NodePortRuntimeState::Degraded, Some(error.into()), message);
    }

    /// Find a public address on the interface selected during preflight.
    ///
    /// An explicit `network.nodeport.ip` must match the VIP family. An advertised address can
    /// select the interface while NodePort uses another address on that interface.
    async fn resolve_public_node_ip_for_family(&self, family: NodePortIpFamily) -> Result<IpAddr> {
        let iface = self
            .iface
            .as_deref()
            .context("missing NodePort interface after preflight")?;

        if let Some(configured_ip) = self.configured_node_ip {
            let configured_family = NodePortIpFamily::from_ip(configured_ip);
            if configured_family == family {
                ensure_iface_owns_ip(iface, configured_ip, "network.nodeport.ip").await?;
                return Ok(configured_ip);
            }

            let configured = configured_family.label();
            let required = family.label();
            return Err(anyhow!(
                "network.nodeport.ip {configured_ip} uses {configured}. The publication needs \
                 a usable {required} address. Update network.nodeport.ip or remove the override."
            ));
        }

        if let Some(configured_ip) = self
            .configured_advertise_addr
            .as_deref()
            .and_then(resolve_advertise_ip)
            .filter(|ip| NodePortIpFamily::from_ip(*ip) == family)
        {
            ensure_iface_owns_ip(iface, configured_ip, "network.advertise_addr").await?;
            return Ok(configured_ip);
        }

        if let Some(node_ip) = detect_iface_ip(iface, Some(family)).await?
            && NodePortIpFamily::from_ip(node_ip) == family
        {
            return Ok(node_ip);
        }

        let error = match family {
            NodePortIpFamily::Ipv4 => format!(
                "nodeport interface {iface} has no usable IPv4 address. \
                 Assign an IPv4 address or configure network.nodeport.ip."
            ),
            NodePortIpFamily::Ipv6 => format!(
                "nodeport interface {iface} has no usable IPv6 address. Assign a global or \
                 unique local IPv6 address or configure network.nodeport.ip. Public NodePort \
                 needs a routable address, so link-local IPv6 addresses cannot be used."
            ),
        };
        Err(anyhow!(error))
    }

    /// Resolve the preferred family used when nodeport autodetect must choose between IPv4 and IPv6.
    fn preferred_runtime_family(&self) -> NodePortIpFamily {
        let (has_ipv4, has_ipv6) = crate::node::address::detect_local_ip_families();
        match infer_default_ip_family(
            self.configured_node_ip,
            self.configured_advertise_addr.as_deref(),
            config::default_ip_family_policy(),
            has_ipv4,
            has_ipv6,
        ) {
            IpFamily::Ipv4 => NodePortIpFamily::Ipv4,
            IpFamily::Ipv6 => NodePortIpFamily::Ipv6,
        }
    }

    /// Re-resolve the runtime iface and node IP from explicit config before any fallback.
    async fn refresh_runtime_identity(&mut self) -> Result<()> {
        self.iface = self.configured_iface.clone();
        self.node_ip = configured_node_ip_from_sources(
            self.configured_node_ip,
            self.configured_advertise_addr.as_deref(),
        );
        self.identity_source = configured_node_ip_source(
            self.configured_node_ip,
            self.configured_advertise_addr.as_deref(),
        );
        let preferred_family = Some(self.preferred_runtime_family());

        if let Some(iface) = self.iface.clone() {
            if self.node_ip.is_none() {
                self.node_ip = detect_iface_ip(&iface, preferred_family).await?;
                if self.node_ip.is_some() {
                    self.identity_source = Some(NodePortIdentitySource::InterfaceAddress);
                }
            }
            return Ok(());
        }

        if let Some(node_ip) = self.node_ip {
            self.iface = detect_iface_for_ip(node_ip).await?;
            return Ok(());
        }

        if let Some((iface, ip)) = detect_default_iface(preferred_family).await? {
            self.iface = Some(iface);
            self.node_ip = Some(ip);
            self.identity_source = Some(NodePortIdentitySource::Autodetect);
        }

        Ok(())
    }

    /// Check whether nodeport has enough local capability to attempt program attachment.
    async fn ensure_runtime_capable(&mut self) -> Result<bool> {
        self.refresh_runtime_identity().await?;

        let Some(iface) = self.iface.clone() else {
            let error = if let Some(node_ip) = self.node_ip {
                format!(
                    "nodeport could not find an interface that owns publication address {node_ip}; set network.nodeport.iface explicitly or assign that address to a usable interface"
                )
            } else {
                "nodeport interface missing; set network.nodeport.iface, configure network.nodeport.ip / network.advertise_addr, or assign a usable address to one up non-loopback interface".to_string()
            };
            self.degrade_runtime(error, "nodeport runtime degraded");
            return Ok(false);
        };
        let Some(node_ip) = self.node_ip else {
            self.degrade_runtime(
                    format!(
                        "nodeport address missing for interface {iface}; set network.nodeport.ip, set a concrete network.advertise_addr, or assign a usable address directly to the interface"
                    ),
                    "nodeport runtime degraded",
                );
            return Ok(false);
        };

        if let Err(err) = ifindex(&iface) {
            self.degrade_runtime(
                format!("nodeport interface {iface} is unavailable: {err:#}"),
                "nodeport runtime degraded",
            );
            return Ok(false);
        }

        if let Err(err) = ensure_iface_owns_ip(
            &iface,
            node_ip,
            match self.identity_source {
                Some(NodePortIdentitySource::NodePortIp) => "network.nodeport.ip",
                Some(NodePortIdentitySource::AdvertiseAddr) => "network.advertise_addr",
                Some(NodePortIdentitySource::InterfaceAddress) => "network.nodeport.iface",
                Some(NodePortIdentitySource::Autodetect) => "nodeport autodetect",
                None => "nodeport identity",
            },
        )
        .await
        {
            self.degrade_runtime(
                format!("nodeport publication identity is inconsistent: {err:#}"),
                "nodeport runtime degraded",
            );
            return Ok(false);
        }

        let resolver = ArtifactResolver::new();
        for name in ["nodeport_tc_ingress", "nodeport_tc_egress"] {
            if let Err(err) = resolver.resolve(name) {
                self.degrade_runtime(
                    format!("nodeport artifact {name} missing: {err:#}"),
                    "nodeport runtime degraded",
                );
                return Ok(false);
            }
        }

        if let Err(err) = map_pin_dir() {
            self.degrade_runtime(
                format!("nodeport bpffs setup failed: {err:#}"),
                "nodeport runtime degraded",
            );
            return Ok(false);
        }

        Ok(true)
    }

    /// Attach the packet hooks once ports used by the previous attachment can be reused.
    /// Return `false` while waiting so discovery can retry without publishing a new socket.
    async fn ensure_attached(&mut self) -> Result<bool> {
        let Some(iface) = self.iface.clone() else {
            return Err(anyhow!("nodeport interface missing after preflight"));
        };
        let Some(node_ip) = self.node_ip else {
            return Err(anyhow!("nodeport IP missing after preflight"));
        };
        if self.attachment.is_some()
            && self.attached_iface.as_deref() == Some(iface.as_str())
            && self.attached_node_ip == Some(node_ip)
        {
            return Ok(true);
        }

        if self.attachment.is_some() {
            self.detach_attachment().await?;
        }
        let map_root = map_pin_dir()?;
        if port_pools::previous_pools_exist(&map_root)? {
            let deadline = self.restart_port_deadline.get_or_insert_with(|| {
                Instant::now() + Duration::from_nanos(super::flow_keys::PORT_REUSE_NS)
            });
            if Instant::now() < *deadline {
                return Ok(false);
            }
        }
        self.restart_port_deadline = None;

        let ifindex = ifindex(&iface)?;
        ensure_clsact(&iface)?;

        // A prior process may have left a named classifier loaded with obsolete selectors.
        detach_tc(&iface, TcAttachType::Ingress, "nodeport_tc_ingress")?;
        detach_tc(&iface, TcAttachType::Egress, "nodeport_tc_egress")?;
        if iface != "lo" {
            detach_tc("lo", TcAttachType::Ingress, "nodeport_tc_ingress")?;
        }

        reset_nodeport_maps(&map_root).context("reset NodePort maps before binding sockets")?;
        self.userspace_flow_clears = 0;

        let mut ingress = load_program("nodeport_tc_ingress", self.capacities)
            .context("load nodeport ingress")?;
        let public_sockets = PublicSockets::open(&mut ingress)?;
        let source_policies = SourcePolicies::open(&mut ingress)?;
        let port_pools = PortPools::open(&mut ingress)?;
        let flow_reclaimer = FlowReclaimer::open(&mut ingress)?;
        let reply = load_program("nodeport_tc_egress", self.capacities)
            .context("load nodeport reply classifier")?;

        attach_tc(
            &mut ingress,
            &iface,
            TcAttachType::Ingress,
            "nodeport_tc_ingress",
        )
        .context("attach nodeport ingress tc")?;
        if iface != "lo"
            && let Err(err) = ensure_clsact("lo").and_then(|()| {
                attach_tc(
                    &mut ingress,
                    "lo",
                    TcAttachType::Ingress,
                    "nodeport_tc_ingress",
                )
            })
        {
            warn!(target: "network", "unable to attach nodeport ingress on loopback: {err:#}");
        }

        info!(
            target: "network",
            iface = %iface,
            ifindex,
            node_ip = %node_ip,
            "nodeport tc programs attached"
        );

        self.attachment = Some(NodePortAttachment {
            ingress,
            reply,
            public_sockets,
            source_policies,
            port_pools,
            flow_reclaimer,
        });
        self.attached_iface = Some(iface.clone());
        self.attached_node_ip = Some(node_ip);
        Ok(true)
    }

    /// Detach one active attachment so nodeport can reattach to a new external identity.
    async fn detach_attachment(&mut self) -> Result<()> {
        let Some(iface) = self.attached_iface.clone() else {
            self.attachment = None;
            self.attached_node_ip = None;
            return Ok(());
        };
        let Some(_attachment) = self.attachment.take() else {
            self.attached_iface = None;
            self.attached_node_ip = None;
            return Ok(());
        };

        detach_tc(&iface, TcAttachType::Ingress, "nodeport_tc_ingress")?;
        let _ = detach_tc("lo", TcAttachType::Ingress, "nodeport_tc_ingress");

        self.host_ingress_attached.clear();
        self.host_ingress_ifindex.clear();
        self.attached_iface = None;
        self.attached_node_ip = None;
        Ok(())
    }

    /// Detach nodeport programs when no mappings remain to avoid side effects on loopback.
    async fn detach_if_idle(&mut self) -> Result<()> {
        if self.attachment.is_none() {
            return Ok(());
        }

        self.detach_attachment().await?;
        self.set_runtime_status(
            NodePortRuntimeState::Pending,
            None,
            "nodeport runtime detached while idle",
        );
        Ok(())
    }

    /// Attach the reply classifier where backend packets enter the publisher. Both local
    /// delivery and routed replies start here, before Linux reaches its forwarding chain.
    async fn ensure_host_ingress(&mut self, network_id: Uuid) -> Result<()> {
        let Some(attachment) = self.attachment.as_mut() else {
            return Ok(());
        };

        let iface = host_access_host_iface_name(network_id);
        let ifindex = match ifindex(&iface) {
            Ok(index) => index,
            Err(err) => {
                self.host_ingress_attached.remove(&network_id);
                self.host_ingress_ifindex.remove(&network_id);
                return Err(err).with_context(|| {
                    format!("nodeport host-access interface {iface} is unavailable")
                });
            }
        };

        if self.host_ingress_attached.contains(&network_id)
            && self.host_ingress_ifindex.get(&network_id) == Some(&ifindex)
        {
            return Ok(());
        }

        ensure_clsact(&iface)?;
        configure_host_access_sysctls(&iface)
            .with_context(|| format!("configure nodeport host-access sysctls on {iface}"))?;
        attach_tc(
            &mut attachment.reply,
            &iface,
            TcAttachType::Ingress,
            "nodeport_tc_egress",
        )
        .context("attach nodeport host-access tc")?;

        info!(
            target: "network",
            iface = %iface,
            ifindex,
            "nodeport host-access tc program attached"
        );
        self.host_ingress_attached.insert(network_id);
        self.host_ingress_ifindex.insert(network_id, ifindex);
        Ok(())
    }
}

/// Extract a stable interface name from link attributes, falling back to `ifindex<N>`.
fn link_name_from_attrs(attributes: &[LinkAttribute], index: u32) -> String {
    attributes
        .iter()
        .find_map(|attr| match attr {
            LinkAttribute::IfName(name) => Some(name.clone()),
            _ => None,
        })
        .unwrap_or_else(|| format!("ifindex{index}"))
}

/// Return true when any address attribute carries the provided IP address.
fn address_attrs_contain_ip(attributes: &[AddressAttribute], needle: IpAddr) -> bool {
    attributes.iter().any(|attr| match attr {
        AddressAttribute::Address(addr) | AddressAttribute::Local(addr) => *addr == needle,
        _ => false,
    })
}

/// Check whether one specific interface currently owns the provided publication IP.
///
/// This path is stricter than generic autodetect because it validates an explicit operator
/// choice in place, including loopback addresses used by the privileged test harness.
async fn iface_owns_ip(iface: &str, node_ip: IpAddr) -> Result<bool> {
    let (conn, handle, _) = new_connection()
        .context("open rtnetlink connection for nodeport interface address validation")?;
    tokio::spawn(conn);

    // Interface validation only needs one link index, but the match-name request is
    // still a rtnetlink stream. Drain it before moving on to address validation.
    let mut links = handle.link().get().match_name(iface.to_string()).execute();
    let mut link_index = None;
    while let Some(link) = links
        .try_next()
        .await
        .context("fetch nodeport interface for address validation")?
    {
        if link_index.is_none() {
            link_index = Some(link.header.index);
        }
    }
    let Some(link_index) = link_index else {
        return Ok(false);
    };

    let mut addr_stream = handle
        .address()
        .get()
        .set_link_index_filter(link_index)
        .execute();
    let mut owns_ip = false;

    while let Some(msg) = addr_stream
        .try_next()
        .await
        .context("enumerate nodeport interface addresses for validation")?
    {
        if address_attrs_contain_ip(&msg.attributes, node_ip) {
            owns_ip = true;
        }
    }

    Ok(owns_ip)
}

/// Filter out addresses that should never become a published NodePort identity.
fn is_usable_nodeport_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => !ip.is_unspecified(),
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_unicast_link_local(),
    }
}

/// Resolve the first usable address in the requested family order from one link-address list.
fn first_ip_from_address_attrs(
    attributes: &[AddressAttribute],
    preferred_family: Option<NodePortIpFamily>,
) -> Option<IpAddr> {
    let mut ipv4 = None;
    let mut ipv6 = None;

    for attr in attributes {
        let Some(candidate) = (match attr {
            AddressAttribute::Address(addr) | AddressAttribute::Local(addr) => Some(*addr),
            _ => None,
        }) else {
            continue;
        };
        if !is_usable_nodeport_ip(candidate) {
            continue;
        }
        match candidate {
            IpAddr::V4(ip) if ipv4.is_none() => ipv4 = Some(IpAddr::V4(ip)),
            IpAddr::V6(ip) if ipv6.is_none() => ipv6 = Some(IpAddr::V6(ip)),
            _ => {}
        }
    }

    match preferred_family {
        Some(NodePortIpFamily::Ipv4) => ipv4.or(ipv6),
        Some(NodePortIpFamily::Ipv6) => ipv6.or(ipv4),
        None => ipv4.or(ipv6),
    }
}

/// Find the interface that owns the provided NodePort address.
async fn detect_iface_for_ip(node_ip: IpAddr) -> Result<Option<String>> {
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport iface lookup")?;
    tokio::spawn(conn);
    let allow_loopback = match node_ip {
        IpAddr::V4(ip) => ip.is_loopback(),
        IpAddr::V6(ip) => ip.is_loopback(),
    };

    // Keep the first owner we find but finish the link scan. This avoids leaving
    // unread link responses behind when NodePort validates an explicit address.
    let mut link_stream = handle.link().get().execute();
    let mut owner = None;
    while let Some(link) = link_stream
        .try_next()
        .await
        .context("enumerate links for nodeport iface lookup")?
    {
        if owner.is_some() {
            continue;
        }

        let index = link.header.index;
        let name = link_name_from_attrs(&link.attributes, index);

        let flags = link.header.flags;
        if !flags.contains(LinkFlags::Up)
            || (!allow_loopback && flags.contains(LinkFlags::Loopback))
        {
            continue;
        }
        if name == MANTISSA_WIREGUARD_IFNAME {
            continue;
        }

        let mut addr_stream = handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();

        while let Some(msg) = addr_stream
            .try_next()
            .await
            .context("enumerate nodeport iface addresses")?
        {
            if address_attrs_contain_ip(&msg.attributes, node_ip) {
                owner = Some(name.clone());
            }
        }
    }

    Ok(owner)
}

/// Confirm that the selected publication interface currently owns the requested NodePort IP.
///
/// Explicit `network.nodeport.ip` and advertise-derived identities are only safe when the
/// chosen attach interface actually carries that address. Rejecting mismatches here prevents
/// NodePort from attaching to one interface while publishing an address that belongs to
/// another interface or is not assigned locally at all.
async fn ensure_iface_owns_ip(iface: &str, node_ip: IpAddr, source: &str) -> Result<()> {
    if iface_owns_ip(iface, node_ip).await? {
        return Ok(());
    }

    match detect_iface_for_ip(node_ip).await? {
        Some(owner) => Err(anyhow!(
            "{source} resolved {node_ip}, but interface {iface} does not own that address; it belongs to {owner}"
        )),
        None => Err(anyhow!(
            "{source} resolved {node_ip}, but that address is not assigned to interface {iface}"
        )),
    }
}

/// Resolve one usable NodePort address assigned to a specific interface.
async fn detect_iface_ip(
    iface: &str,
    preferred_family: Option<NodePortIpFamily>,
) -> Result<Option<IpAddr>> {
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport iface ip lookup")?;
    tokio::spawn(conn);

    // Capture the interface index and drain the link stream before reading addresses.
    // This keeps the netlink connection clean even though interface names are unique.
    let mut links = handle.link().get().match_name(iface.to_string()).execute();
    let mut link_index = None;
    while let Some(link) = links
        .try_next()
        .await
        .context("fetch nodeport interface link")?
    {
        if link_index.is_none() {
            link_index = Some(link.header.index);
        }
    }
    let Some(link_index) = link_index else {
        return Ok(None);
    };

    let mut addr_stream = handle
        .address()
        .get()
        .set_link_index_filter(link_index)
        .execute();
    let mut selected = None;

    while let Some(msg) = addr_stream
        .try_next()
        .await
        .context("enumerate nodeport interface addresses")?
    {
        if selected.is_none()
            && let Some(ip) = first_ip_from_address_attrs(&msg.attributes, preferred_family)
        {
            selected = Some(ip);
        }
    }

    Ok(selected)
}

/// Pick the first up, non-loopback interface that has a usable NodePort address.
///
/// The preferred family comes from the same default-family policy used by auto-created
/// networks, so IPv6-only hosts resolve an IPv6 identity automatically while dual-stack
/// hosts keep the existing IPv4-first behavior unless the operator explicitly prefers IPv6.
async fn detect_default_iface(
    preferred_family: Option<NodePortIpFamily>,
) -> Result<Option<(String, IpAddr)>> {
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport autodetect")?;
    tokio::spawn(conn);

    // Autodetect chooses the first usable interface, but it still consumes the full
    // link dump so later messages do not outlive the request receiver.
    let mut link_stream = handle.link().get().execute();
    let mut selected = None;
    while let Some(link) = link_stream
        .try_next()
        .await
        .context("enumerate links for nodeport autodetect")?
    {
        if selected.is_some() {
            continue;
        }

        let index = link.header.index;
        let name = link_name_from_attrs(&link.attributes, index);

        let flags = link.header.flags;
        if !flags.contains(LinkFlags::Up) || flags.contains(LinkFlags::Loopback) {
            continue;
        }
        if name == MANTISSA_WIREGUARD_IFNAME {
            continue;
        }

        let mut addr_stream = handle
            .address()
            .get()
            .set_link_index_filter(index)
            .execute();

        while let Some(msg) = addr_stream
            .try_next()
            .await
            .context("enumerate nodeport autodetect addresses")?
        {
            if let Some(ip) = first_ip_from_address_attrs(&msg.attributes, preferred_family) {
                selected = Some((name.clone(), ip));
            }
        }
    }

    Ok(selected)
}

/// Resolve a kernel ifindex for a given interface name so tc programs can attach.
fn ifindex(ifname: &str) -> Result<u32> {
    let cstr = CString::new(ifname).context("convert interface name")?;
    let idx = unsafe { if_nametoindex(cstr.as_ptr()) };
    if idx == 0 {
        return Err(anyhow!("interface {ifname} not found"));
    }
    Ok(idx)
}

/// Look up the host-access ifindex to redirect nodeport traffic into the dataplane.
fn overlay_ifindex(network_id: Uuid) -> Result<u32> {
    let ifname = host_access_host_iface_name(network_id);
    ifindex(&ifname).with_context(|| format!("lookup host access {ifname}"))
}

/// Resolve the host-access interface MAC so loopback redirects can set a valid source MAC.
async fn host_access_mac(network_id: Uuid) -> Result<[u8; 6]> {
    let ifname = host_access_host_iface_name(network_id);
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport mac lookup")?;
    tokio::spawn(conn);

    let Some(link) = handle
        .link()
        .get()
        .match_name(ifname.clone())
        .execute()
        .try_next()
        .await
        .context("fetch nodeport host access link")?
    else {
        return Err(anyhow!("host access interface {ifname} not found"));
    };

    let addr = link
        .attributes
        .iter()
        .find_map(|attr| match attr {
            LinkAttribute::Address(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .ok_or_else(|| anyhow!("host access interface {ifname} missing mac"))?;

    if addr.len() != 6 {
        return Err(anyhow!(
            "host access interface {ifname} returned invalid mac length {}",
            addr.len()
        ));
    }

    let mut mac = [0u8; 6];
    mac.copy_from_slice(&addr);
    Ok(mac)
}

/// Resolve the host-access interface address to use for NodePort SNAT in the matching family.
async fn host_access_ip(network_id: Uuid, family: NodePortIpFamily) -> Result<IpAddr> {
    let ifname = host_access_host_iface_name(network_id);
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport ip lookup")?;
    tokio::spawn(conn);

    // Host-access lookups run during publication refreshes; drain the link response
    // before using the first matching interface index for address lookup.
    let mut links = handle.link().get().match_name(ifname.clone()).execute();
    let mut link_index = None;
    while let Some(link) = links
        .try_next()
        .await
        .context("fetch nodeport host access link for ip")?
    {
        if link_index.is_none() {
            link_index = Some(link.header.index);
        }
    }
    let Some(link_index) = link_index else {
        return Err(anyhow!("host access interface {ifname} not found"));
    };

    let mut addr_stream = handle
        .address()
        .get()
        .set_link_index_filter(link_index)
        .execute();
    let mut selected = None;

    while let Some(msg) = addr_stream
        .try_next()
        .await
        .context("enumerate host access addresses")?
    {
        if selected.is_none()
            && let Some(ip) = first_ip_from_address_attrs(&msg.attributes, Some(family))
        {
            selected = Some(ip);
        }
    }

    if let Some(ip) = selected {
        return Ok(ip);
    }

    let family_label = match family {
        NodePortIpFamily::Ipv4 => "IPv4",
        NodePortIpFamily::Ipv6 => "IPv6",
    };
    Err(anyhow!(
        "host access interface {ifname} missing {family_label} address"
    ))
}

/// Resolve the configured MTU on one host-access interface so NodePort can clamp TCP MSS.
///
/// The public dataplane rewrites traffic into the overlay through the host-access veth, so
/// its MTU is the authoritative bound for the initial SYN MSS the backend should observe.
async fn host_access_mtu(network_id: Uuid) -> Result<u32> {
    let ifname = host_access_host_iface_name(network_id);
    let (conn, handle, _) =
        new_connection().context("open rtnetlink connection for nodeport MTU lookup")?;
    tokio::spawn(conn);

    // MTU lookup is another single-value query over a stream. Track whether the link
    // existed separately from whether it carried an MTU while draining all responses.
    let mut links = handle.link().get().match_name(ifname.clone()).execute();
    let mut found_link = false;
    let mut mtu = None;
    while let Some(link) = links
        .try_next()
        .await
        .context("fetch nodeport host access link for MTU")?
    {
        found_link = true;
        if mtu.is_none() {
            mtu = link.attributes.iter().find_map(|attr| match attr {
                LinkAttribute::Mtu(value) => Some(*value),
                _ => None,
            });
        }
    }
    if !found_link {
        return Err(anyhow!("host access interface {ifname} not found"));
    }

    mtu.ok_or_else(|| anyhow!("host access interface {ifname} missing MTU"))
}

/// Convert one host-access MTU into the per-family TCP MSS ceiling programmed into BPF maps.
///
/// Userspace computes this once during reconciliation so the tc programs only need to read a
/// scalar MSS value from their host map before clamping SYN options.
fn tcp_mss_for_family(mtu: u32, family: NodePortIpFamily) -> Result<u16> {
    let value = match family {
        NodePortIpFamily::Ipv4 => ipv4_tcp_mss_from_mtu(mtu),
        NodePortIpFamily::Ipv6 => ipv6_tcp_mss_from_mtu(mtu),
    };
    value.ok_or_else(|| anyhow!("MTU {mtu} is too small for {family:?} TCP"))
}

/// Convert one IPv4 MTU into the largest TCP MSS that still fits on that link.
fn ipv4_tcp_mss_from_mtu(mtu: u32) -> Option<u16> {
    mtu.checked_sub(IPV4_TCP_HEADER_BYTES)
        .and_then(|mss| u16::try_from(mss).ok())
}

/// Convert one IPv6 MTU into the largest TCP MSS that still fits on that link.
fn ipv6_tcp_mss_from_mtu(mtu: u32) -> Option<u16> {
    mtu.checked_sub(IPV6_TCP_HEADER_BYTES)
        .and_then(|mss| u16::try_from(mss).ok())
}

/// # Description:
///
/// Apply the configured NodePort map capacities before Aya creates or reuses the pinned tc
/// maps that back public publication and conntrack state.
fn configure_nodeport_loader_capacities(
    loader: &mut EbpfLoader<'_>,
    capacities: NodePortMapCapacities,
) -> Result<()> {
    let vip_capacity = capacities.vip_u32()?;
    let host_capacity = capacities.host_u32()?;
    let flow_capacity = capacities.flow_u32()?;

    for map_name in [
        IPV4_MAPS.vip_map,
        IPV4_MAPS.return_map,
        IPV6_MAPS.vip_map,
        IPV6_MAPS.return_map,
    ] {
        loader.map_max_entries(map_name, vip_capacity);
    }

    // During a selector change the old and new sockets can both be held until the maps agree.
    let pool_capacity = host_capacity.saturating_mul(4);
    let reserved_ports = pool_capacity.saturating_mul(super::flow_keys::PORTS_PER_POOL as u32);
    loader.map_max_entries(
        SOCKET_MAP_NAME,
        vip_capacity
            .saturating_mul(2)
            .saturating_add(reserved_ports),
    );
    loader.map_max_entries(SOURCE_POLICY_MAP_NAME, vip_capacity);
    loader.map_max_entries(POOL_MAP_NAME, pool_capacity);
    for map_name in [FLOW_CLIENTS_MAP, FLOW_PORTS_MAP] {
        loader.map_max_entries(map_name, flow_capacity.saturating_mul(4).max(256));
    }
    for map_name in [IPV4_MAPS.host_map, IPV6_MAPS.host_map] {
        loader.map_max_entries(map_name, host_capacity);
    }
    for map_name in [
        IPV4_MAPS.forward_map,
        IPV4_MAPS.reverse_map,
        IPV6_MAPS.forward_map,
        IPV6_MAPS.reverse_map,
    ] {
        loader.map_max_entries(map_name, flow_capacity);
    }

    Ok(())
}

/// Load a tc program from embedded bytecode or an explicit BPF artifact override.
fn load_program(name: &str, capacities: NodePortMapCapacities) -> Result<Ebpf> {
    let resolver = ArtifactResolver::new();
    let object = resolver
        .resolve(name)
        .with_context(|| format!("resolve nodeport artifact {name}"))?;
    let map_pin_path = map_pin_dir()?;
    let loopback_ifindex;
    let mut loader = EbpfLoader::new();
    loader.default_map_pin_directory(&map_pin_path);
    loader.map_pin_path(
        SOURCE_POLICY_MAP_NAME,
        map_pin_path.join(SOURCE_POLICY_MAP_NAME),
    );
    for name in [
        SOCKET_MAP_NAME,
        POOL_MAP_NAME,
        FLOW_CLIENTS_MAP,
        FLOW_PORTS_MAP,
    ] {
        loader.map_pin_path(name, map_pin_path.join(name));
    }
    if name == "nodeport_tc_ingress" {
        loopback_ifindex = ifindex("lo")?;
        loader.override_global("NODEPORT_LOOPBACK_IFINDEX", &loopback_ifindex, true);
    }

    configure_nodeport_loader_capacities(&mut loader, capacities)
        .context("configure nodeport bpf map capacities")?;
    let bpf = load_bpf_object(&mut loader, &object)
        .with_context(|| format!("load nodeport ebpf object {}", object.label()))?;
    Ok(bpf)
}

/// Load one resolved NodePort BPF object from embedded bytes or an explicit file override.
fn load_bpf_object(loader: &mut EbpfLoader<'_>, object: &BpfObject) -> Result<Ebpf> {
    match object {
        BpfObject::Embedded { bytes, .. } => Ok(loader.load(bytes)?),
        BpfObject::File { path } => Ok(loader.load_file(path)?),
    }
}

/// Ensure a clsact qdisc exists so tc programs can attach on an interface.
fn ensure_clsact(iface: &str) -> Result<()> {
    match qdisc_add_clsact(iface) {
        Ok(()) => Ok(()),
        Err(TcError::IoError(err)) if err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(TcError::NetlinkError(err)) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(err) => Err(anyhow!("ensure clsact qdisc on {iface}: {err}")),
    }
}

/// Read the per-interface setting used by the kernel route lookup on replies. A socket
/// needs this check before its source rule can admit external clients.
fn check_host_forwarding(iface: &str, family: NodePortIpFamily) -> Result<()> {
    let directory = match family {
        NodePortIpFamily::Ipv4 => "/proc/sys/net/ipv4/conf",
        NodePortIpFamily::Ipv6 => "/proc/sys/net/ipv6/conf",
    };
    let path = Path::new(directory).join(iface).join("forwarding");
    let setting = fs::read_to_string(&path)
        .with_context(|| format!("read the forwarding setting at {}", path.display()))?;
    let enabled = setting
        .trim()
        .parse::<i32>()
        .with_context(|| format!("read an integer forwarding setting at {}", path.display()))?
        != 0;
    anyhow::ensure!(
        enabled,
        "{} forwarding is disabled on host-access interface {iface}",
        family.label()
    );

    Ok(())
}

/// Set host-access sysctls so local hairpin replies are accepted by the kernel.
fn configure_host_access_sysctls(iface: &str) -> Result<()> {
    // Hairpin replies arrive on the host-access veth with a local source, so we must
    // explicitly accept local sources and disable strict reverse-path filtering there.
    write_ipv4_sysctl(iface, "accept_local", "1").context("set nodeport accept_local")?;
    // Loopback-backed NodePort tests and local curls can route 127/8 over the host-access
    // veth after eBPF rewrites, which Linux rejects unless route_localnet is enabled on the
    // receiving interface.
    write_ipv4_sysctl(iface, "route_localnet", "1").context("set nodeport route_localnet")?;
    write_ipv4_sysctl(iface, "rp_filter", "0").context("disable nodeport rp_filter")?;
    Ok(())
}

/// Write a per-interface IPv4 sysctl to allow nodeport hairpin responses.
fn write_ipv4_sysctl(iface: &str, key: &str, value: &str) -> Result<()> {
    let path = Path::new("/proc/sys/net/ipv4/conf").join(iface).join(key);
    // The sysctl path expects newline-terminated values.
    fs::write(&path, format!("{value}\n"))
        .with_context(|| format!("write sysctl {}", path.display()))?;
    Ok(())
}

/// Attach a tc program to the provided interface, tolerating existing attachments.
fn attach_tc(
    bpf: &mut Ebpf,
    iface: &str,
    attach_type: TcAttachType,
    program_name: &str,
) -> Result<()> {
    let program = bpf
        .program_mut(program_name)
        .ok_or_else(|| anyhow!("nodeport program missing"))?;
    let tc: &mut SchedClassifier = program.try_into()?;
    match tc.load() {
        Ok(()) => {}
        Err(ProgramError::AlreadyLoaded) => {}
        Err(err) => return Err(err.into()),
    }
    // NodePort replaces classifiers by their stable netlink names. Explicitly retain netlink
    // attachment on kernels where Aya otherwise selects TCX, which cannot be removed by the
    // named cleanup path and would stack stale programs with obsolete map references.
    match tc.attach_with_options(
        iface,
        attach_type,
        TcAttachOptions::Netlink(NlOptions::default()),
    ) {
        Ok(_) => {}
        Err(ProgramError::AlreadyAttached) => {}
        Err(err) => return Err(err.into()),
    }
    Ok(())
}

/// Removes TC programs without failing if another cleanup pass already removed them.
fn detach_tc(iface: &str, attach_type: TcAttachType, program_name: &str) -> Result<()> {
    let mut candidates = vec![program_name.to_string()];
    let truncated: String = program_name.chars().take(15).collect();
    if truncated != program_name {
        candidates.push(truncated);
    }

    for name in candidates {
        match qdisc_detach_program(iface, attach_type, &name) {
            Ok(()) => {}
            Err(TcError::IoError(err)) if err.kind() == io::ErrorKind::NotFound => {}
            Err(TcError::NetlinkError(err)) if err.raw_os_error() == Some(libc::ENOENT) => {}
            Err(err) => return Err(err.into()),
        }
    }

    Ok(())
}

struct ArtifactResolver {
    inner: BpfObjectResolver,
}

impl ArtifactResolver {
    /// Build a resolver that prefers explicit BPF artifacts before embedded bytecode.
    fn new() -> Self {
        Self {
            inner: BpfObjectResolver::new(config::bpf_artifact_dir()),
        }
    }

    /// Find a compiled BPF object for the requested program name.
    fn resolve(&self, name: &str) -> Result<BpfObject> {
        self.inner.resolve(name)
    }
}

/// Return the nodeport map pin directory and ensure it exists.
fn map_pin_dir() -> Result<PathBuf> {
    ensure_bpffs().context("prepare bpffs mount")?;
    let path = PathBuf::from("/sys/fs/bpf/mantissa/nodeport");
    fs::create_dir_all(&path)
        .with_context(|| format!("create nodeport map directory {}", path.display()))?;
    Ok(path)
}

/// Read one pinned per-CPU stats map and aggregate its counters across every CPU slot.
fn read_counter_map(name: &str) -> Result<NodePortPacketCounters> {
    let base = map_pin_dir()?;
    let map = open_map(&base, name).with_context(|| format!("open {name}"))?;
    let array = PerCpuArray::<_, NodePortPacketCounters>::try_from(Map::PerCpuArray(map))
        .with_context(|| format!("interpret {name} as per-cpu stats array"))?;
    let values = array
        .get(&0, 0)
        .with_context(|| format!("read counter slot from {name}"))?;

    let mut counters = NodePortPacketCounters::default();
    for value in values.iter().copied() {
        counters.packets += value.packets;
        counters.bytes += value.bytes;
        counters.drops += value.drops;
    }

    Ok(counters)
}

/// Read one pinned per-CPU `u64` array and aggregate each index across every CPU slot.
fn read_u64_percpu_array(name: &str, entries: usize) -> Result<Vec<u64>> {
    let base = map_pin_dir()?;
    let map = open_map(&base, name).with_context(|| format!("open {name}"))?;
    let array = PerCpuArray::<_, u64>::try_from(Map::PerCpuArray(map))
        .with_context(|| format!("interpret {name} as per-cpu u64 array"))?;
    let mut totals = vec![0u64; entries];
    for (index, total) in totals.iter_mut().enumerate() {
        let values = array
            .get(&(index as u32), 0)
            .with_context(|| format!("read counter slot {index} from {name}"))?;
        for value in values.iter().copied() {
            *total += value;
        }
    }
    Ok(totals)
}

/// Count the number of live entries in one pinned BPF map by walking its keys through the
/// kernel `get_next_key` interface.
fn count_pinned_map_entries<K>(name: &str) -> Result<usize>
where
    K: Pod + Copy + Default,
{
    let base = map_pin_dir()?;
    let map = open_map(&base, name).with_context(|| format!("open {name}"))?;
    count_map_keys::<K>(map.fd().as_fd().as_raw_fd())
}

/// Clear every stale NodePort flow mapping identified during one selector sync.
///
/// The sync path removes stale selectors from the public VIP maps before calling this helper,
/// which guarantees new packets cannot recreate the old translation while flow cleanup walks
/// the pinned forward and reverse caches.
fn clear_stale_nodeport_flows(
    base: &Path,
    stale: &[(NodePortSelector, NodePortPublishedMapping)],
) -> Result<u64> {
    let mut cleared_pairs = 0u64;
    for (selector, mapping) in stale {
        cleared_pairs =
            cleared_pairs.saturating_add(clear_nodeport_flows(base, *selector, *mapping)?);
    }
    Ok(cleared_pairs)
}

/// Clear one stale selector's flow cache from the family that owns its VIP.
///
/// Selector cleanup is family-local because IPv4 and IPv6 NodePort use separate pinned map
/// sets. Matching on the resolved mapping keeps the cleanup rules aligned with the current map
/// layout instead of depending on stringly-typed pin names at call sites.
fn clear_nodeport_flows(
    base: &Path,
    selector: NodePortSelector,
    mapping: NodePortPublishedMapping,
) -> Result<u64> {
    match (mapping.vip, mapping.node_ip) {
        (IpAddr::V4(vip), IpAddr::V4(node_ip)) => {
            clear_nodeport_flows_v4(base, selector, vip, mapping.vip_port, node_ip)
        }
        (IpAddr::V6(vip), IpAddr::V6(node_ip)) => {
            clear_nodeport_flows_v6(base, selector, vip, mapping.vip_port, node_ip)
        }
        (vip, node_ip) => Err(anyhow!(
            "nodeport stale mapping used mixed IP families: vip={vip} node_ip={node_ip}"
        )),
    }
}

/// Clear stale IPv4 forward and reverse flow entries for one published selector.
///
/// Both directions must be purged together so no reply packet can keep using a public mapping
/// that the control plane has already retired or repointed.
fn clear_nodeport_flows_v4(
    base: &Path,
    selector: NodePortSelector,
    vip: std::net::Ipv4Addr,
    vip_port: u16,
    node_ip: std::net::Ipv4Addr,
) -> Result<u64> {
    let mut cleared_pairs = 0u64;
    if let Ok(fwd_map) = open_map(base, IPV4_MAPS.forward_map) {
        cleared_pairs = cleared_pairs.saturating_add(clear_nodeport_forward_flows_v4(
            fwd_map.fd().as_fd().as_raw_fd(),
            selector,
            vip,
            vip_port,
            node_ip,
        )?);
    }
    if let Ok(rev_map) = open_map(base, IPV4_MAPS.reverse_map) {
        clear_nodeport_reverse_flows_v4(
            rev_map.fd().as_fd().as_raw_fd(),
            selector,
            vip,
            vip_port,
            node_ip,
        )?;
    }
    Ok(cleared_pairs)
}

/// Clear stale IPv6 forward and reverse flow entries for one published selector.
///
/// IPv6 cleanup follows the same selector-level contract as IPv4 so dual-stack services do not
/// need different churn semantics during public mapping updates.
fn clear_nodeport_flows_v6(
    base: &Path,
    selector: NodePortSelector,
    vip: std::net::Ipv6Addr,
    vip_port: u16,
    node_ip: std::net::Ipv6Addr,
) -> Result<u64> {
    let mut cleared_pairs = 0u64;
    if let Ok(fwd_map) = open_map(base, IPV6_MAPS.forward_map) {
        cleared_pairs = cleared_pairs.saturating_add(clear_nodeport_forward_flows_v6(
            fwd_map.fd().as_fd().as_raw_fd(),
            selector,
            vip,
            vip_port,
            node_ip,
        )?);
    }
    if let Ok(rev_map) = open_map(base, IPV6_MAPS.reverse_map) {
        clear_nodeport_reverse_flows_v6(
            rev_map.fd().as_fd().as_raw_fd(),
            selector,
            vip,
            vip_port,
            node_ip,
        )?;
    }
    Ok(cleared_pairs)
}

/// Remove IPv4 forward flows that still point at one stale public selector.
///
/// Forward flow keys are shared by every packet that was already translated into the overlay
/// VIP tuple, so cleanup also checks the cached public port and node IP before deleting an
/// entry. That avoids clearing unrelated selectors that intentionally share a VIP target.
fn clear_nodeport_forward_flows_v4(
    fd: std::os::fd::RawFd,
    selector: NodePortSelector,
    vip: std::net::Ipv4Addr,
    vip_port: u16,
    node_ip: std::net::Ipv4Addr,
) -> Result<u64> {
    let mut cleared_pairs = 0u64;
    visit_map_keys::<Flow4, _>(fd, |next| {
        let matches_selector = lookup_elem::<Flow4, NodePortNat>(fd, &next)?
            .map(|entry| {
                next.dst == u32::from_ne_bytes(vip.octets())
                    && next.dst_port == vip_port.to_be()
                    && next.proto == selector.protocol.number()
                    && entry.node_ip == u32::from_ne_bytes(node_ip.octets())
                    && entry.node_port == selector.port.to_be()
            })
            .unwrap_or(false);
        if matches_selector {
            cleared_pairs += 1;
        }
        Ok(matches_selector)
    })?;
    Ok(cleared_pairs)
}

/// Remove IPv4 reverse flows that still restore one stale public selector.
///
/// Reverse keys already carry the VIP tuple, but the cached NAT value still disambiguates
/// multiple public ports that intentionally share the same service target.
fn clear_nodeport_reverse_flows_v4(
    fd: std::os::fd::RawFd,
    selector: NodePortSelector,
    vip: std::net::Ipv4Addr,
    vip_port: u16,
    node_ip: std::net::Ipv4Addr,
) -> Result<()> {
    visit_map_keys::<Flow4, _>(fd, |next| {
        let matches_selector = lookup_elem::<Flow4, NodePortNat>(fd, &next)?
            .map(|entry| {
                next.src == u32::from_ne_bytes(vip.octets())
                    && next.src_port == vip_port.to_be()
                    && next.proto == selector.protocol.number()
                    && entry.node_ip == u32::from_ne_bytes(node_ip.octets())
                    && entry.node_port == selector.port.to_be()
            })
            .unwrap_or(false);
        Ok(matches_selector)
    })
}

/// Remove IPv6 forward flows that still point at one stale public selector.
///
/// Matching the cached public selector in the NAT value keeps cleanup precise even when more
/// than one external port targets the same IPv6 VIP and service port.
fn clear_nodeport_forward_flows_v6(
    fd: std::os::fd::RawFd,
    selector: NodePortSelector,
    vip: std::net::Ipv6Addr,
    vip_port: u16,
    node_ip: std::net::Ipv6Addr,
) -> Result<u64> {
    let mut cleared_pairs = 0u64;
    visit_map_keys::<Flow6, _>(fd, |next| {
        let matches_selector = lookup_elem::<Flow6, NodePortNat6>(fd, &next)?
            .map(|entry| {
                next.dst == vip.octets()
                    && next.dst_port == vip_port.to_be()
                    && next.proto == selector.protocol.number()
                    && entry.node_ip == node_ip.octets()
                    && entry.node_port == selector.port.to_be()
            })
            .unwrap_or(false);
        if matches_selector {
            cleared_pairs += 1;
        }
        Ok(matches_selector)
    })?;
    Ok(cleared_pairs)
}

/// Remove IPv6 reverse flows that still restore one stale public selector.
///
/// The reverse direction uses the same selector match as the forward map so the two caches
/// retire together and leave no half-stale return path behind.
fn clear_nodeport_reverse_flows_v6(
    fd: std::os::fd::RawFd,
    selector: NodePortSelector,
    vip: std::net::Ipv6Addr,
    vip_port: u16,
    node_ip: std::net::Ipv6Addr,
) -> Result<()> {
    visit_map_keys::<Flow6, _>(fd, |next| {
        let matches_selector = lookup_elem::<Flow6, NodePortNat6>(fd, &next)?
            .map(|entry| {
                next.src == vip.octets()
                    && next.src_port == vip_port.to_be()
                    && next.proto == selector.protocol.number()
                    && entry.node_ip == node_ip.octets()
                    && entry.node_port == selector.port.to_be()
            })
            .unwrap_or(false);
        Ok(matches_selector)
    })
}

/// Iterate every key in one pinned BPF map so stale entries can be deleted in place.
///
/// Resetting the cursor after a delete mirrors the kernel's `get_next_key` contract and keeps
/// cleanup correct even when adjacent entries are removed during the same scan.
fn visit_map_keys<K, F>(fd: std::os::fd::RawFd, mut visitor: F) -> Result<()>
where
    K: Pod + Copy + Default,
    F: FnMut(K) -> Result<bool>,
{
    let mut cursor = None;
    while let Some(next) = next_map_key(fd, cursor.as_ref())? {
        if visitor(next)? {
            let _ = delete_elem(fd, &next);
            cursor = None;
        } else {
            cursor = Some(next);
        }
    }

    Ok(())
}

/// Advance a BPF map walk from the caller's cursor so reclamation can resume on the next refresh.
fn next_map_key<K: Pod + Default>(fd: RawFd, cursor: Option<&K>) -> Result<Option<K>> {
    // `BPF_MAP_GET_NEXT_KEY` walks pinned maps without needing Aya map wrappers.
    const BPF_MAP_GET_NEXT_KEY: libc::c_uint = 4;

    #[repr(C)]
    struct BpfAttrKeyIter {
        map_fd: u32,
        _pad: u32,
        key: u64,
        next_key: u64,
    }

    let mut next = K::default();
    let mut iter = BpfAttrKeyIter {
        map_fd: fd as u32,
        _pad: 0,
        key: cursor.map_or(0, |key| key as *const K as u64),
        next_key: &mut next as *mut K as u64,
    };
    let result = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_GET_NEXT_KEY,
            &mut iter,
            mem::size_of::<BpfAttrKeyIter>(),
        )
    };
    if result >= 0 {
        return Ok(Some(next));
    }

    let error = io::Error::last_os_error();
    if error.kind() == io::ErrorKind::NotFound {
        return Ok(None);
    }
    Err(error).context("read the next NodePort map key")
}

/// Count the current number of keys in one pinned BPF map without mutating its contents.
fn count_map_keys<K>(fd: std::os::fd::RawFd) -> Result<usize>
where
    K: Pod + Copy + Default,
{
    let mut count = 0usize;
    visit_map_keys::<K, _>(fd, |_next| {
        count = count.saturating_add(1);
        Ok(false)
    })?;
    Ok(count)
}

/// Remove pinned nodeport maps so new layouts can be loaded atomically.
fn reset_nodeport_maps(root: &Path) -> Result<()> {
    let maps = [
        "NODEPORT_FWD",
        "NODEPORT_FWD_V6",
        "NODEPORT_REV",
        "NODEPORT_REV_V6",
        "NODEPORT_VIPS",
        "NODEPORT_VIPS_V6",
        "NODEPORT_RETURNS",
        "NODEPORT_RETURNS_V6",
        "NODEPORT_HOST",
        "NODEPORT_HOST_V6",
        "NODEPORT_TC_INGRESS_STATS",
        "NODEPORT_TC_INGRESS_DROP_REASONS",
        "NODEPORT_TC_EGRESS_STATS",
        "NODEPORT_TC_FLOW_EVENTS",
        SOURCE_POLICY_MAP_NAME,
        SOCKET_MAP_NAME,
        POOL_MAP_NAME,
        FLOW_CLIENTS_MAP,
        FLOW_PORTS_MAP,
    ];

    for name in maps {
        let path = root.join(name);
        if path.exists() {
            fs::remove_file(&path)
                .with_context(|| format!("remove nodeport map {}", path.display()))?;
        }
    }

    Ok(())
}

/// Update a pinned BPF map entry with the provided key/value pair.
fn update_elem<K: Pod, V: Pod>(fd: i32, key: &K, val: &V) -> Result<()> {
    // `BPF_MAP_UPDATE_ELEM` lets NodePort publish VIP, host, and flow entries atomically.
    const BPF_MAP_UPDATE_ELEM: libc::c_uint = 2;

    #[repr(C)]
    struct BpfAttrUpsert {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
        flags: u64,
    }

    let mut attr = BpfAttrUpsert {
        map_fd: fd as u32,
        _pad: 0,
        key: key as *const _ as u64,
        value: val as *const _ as u64,
        flags: 0,
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_UPDATE_ELEM,
            &mut attr as *mut _,
            mem::size_of::<BpfAttrUpsert>(),
        )
    };
    if ret < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Delete a pinned BPF map entry when it is no longer needed.
fn delete_elem<K: Pod>(fd: i32, key: &K) -> Result<()> {
    // `BPF_MAP_DELETE_ELEM` removes stale selectors and cached reverse-flow state.
    const BPF_MAP_DELETE_ELEM: libc::c_uint = 3;

    #[repr(C)]
    struct BpfAttrDelete {
        map_fd: u32,
        _pad: u32,
        key: u64,
    }

    let mut attr = BpfAttrDelete {
        map_fd: fd as u32,
        _pad: 0,
        key: key as *const _ as u64,
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_DELETE_ELEM,
            &mut attr as *mut _,
            mem::size_of::<BpfAttrDelete>(),
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(());
        }
        return Err(err.into());
    }
    Ok(())
}

/// Look up one pinned BPF map entry by key, returning `None` when the entry is absent.
///
/// Selector cleanup uses direct lookups while iterating flow keys so it can distinguish
/// multiple public selectors that intentionally reuse the same VIP target tuple.
fn lookup_elem<K: Pod, V: Pod + Default>(fd: i32, key: &K) -> Result<Option<V>> {
    // `BPF_MAP_LOOKUP_ELEM` reads reverse-flow metadata before deciding whether to delete a key.
    const BPF_MAP_LOOKUP_ELEM: libc::c_uint = 1;

    #[repr(C)]
    struct BpfAttrLookup {
        map_fd: u32,
        _pad: u32,
        key: u64,
        value: u64,
    }

    let mut value = V::default();
    let mut attr = BpfAttrLookup {
        map_fd: fd as u32,
        _pad: 0,
        key: key as *const _ as u64,
        value: &mut value as *mut _ as u64,
    };

    let ret = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_LOOKUP_ELEM,
            &mut attr as *mut _,
            mem::size_of::<BpfAttrLookup>(),
        )
    };
    if ret < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(None);
        }
        return Err(err.into());
    }
    Ok(Some(value))
}

/// Open a pinned map by name using the same search order as the core BPF loader.
fn open_map(base: &Path, name: &str) -> Result<MapData> {
    let candidates = [
        base.join(name),
        base.join("tc").join("globals").join(name),
        Path::new("/sys/fs/bpf/tc/globals").join(name),
    ];

    for candidate in candidates {
        if let Ok(map) = MapData::from_pin(&candidate) {
            return Ok(map);
        }
    }

    Err(anyhow!("map {name} not found in expected pin locations"))
}

/// Ensure the bpffs filesystem is mounted so pinned maps can be accessed.
fn ensure_bpffs() -> Result<()> {
    let mountpoint = Path::new("/sys/fs/bpf");
    if !mountpoint.exists() {
        fs::create_dir_all(mountpoint).context("create /sys/fs/bpf")?;
    }

    if is_bpffs(mountpoint) {
        return Ok(());
    }

    mount(
        Some("bpffs"),
        mountpoint,
        Some("bpf"),
        MsFlags::empty(),
        None::<&str>,
    )
    .context("mount bpffs")
}

/// Check whether the provided path is backed by bpffs.
fn is_bpffs(path: &Path) -> bool {
    statfs(path)
        .map(|s| s.filesystem_type() == BPF_FS_MAGIC)
        .unwrap_or(false)
}
