//! Manage the Linux sockets, classifiers and maps used to publish NodePort traffic.

use super::{
    NODEPORT_INGRESS_DROP_REASON_COUNT, NodePortFlowDiagnostics, NodePortIdentitySource,
    NodePortIngressDropReasons, NodePortMapping, NodePortPacketCounters, NodePortProtocol,
    NodePortPublication, NodePortPublications, NodePortRuntimeState, NodePortSelector,
    NodePortStatus, SourceEndpoint, configured_node_ip_from_sources, configured_node_ip_source,
    flow_events,
    flow_keys::{
        PORT_PAGES_MAP, PORT_PRESSURE_MAP, ReplyPath, SOURCE_TABLE_FLAGS, SOURCE_TABLES_MAP,
        SourceHeader, SourceSlot,
    },
    nodeport_capacity_error, projected_active_networks_after_sync,
    publication_layout::{NodePortEntry, NodePortEntry6, NodePortKey},
    resolve_advertise_ip,
};
use crate::config;
use crate::ip_family::{IpFamily, infer_default_ip_family};
use crate::network::addressing::interface_index;
use crate::network::attachment::host_access_host_iface_name;
use crate::network::embedded_bpf::{BpfObject, BpfObjectResolver};
use crate::network::lb::{BackendTable, service_backend_table};
use crate::network::map_capacity::{PUBLIC_FLOW_SLOT_BYTES, PublicMapCapacity};
use crate::network::wireguard::MANTISSA_WIREGUARD_IFNAME;
use crate::services::ServiceRegistry;
use anyhow::{Context, Result, anyhow};
use aya::Pod;
use aya::maps::{Array, HashOfMaps, Map, MapData, MapError, PerCpuArray};
use aya::programs::ProgramError;
use aya::programs::tc::{
    NlOptions, SchedClassifier, SchedClassifierLink, SchedClassifierLinkId, TcAttachOptions,
    TcAttachType, TcError, qdisc_add_clsact, qdisc_detach_program,
};
use aya::{Ebpf, EbpfLoader};
use futures::TryStreamExt;
use nix::mount::{MsFlags, mount};
use nix::sys::statfs::{BPF_FS_MAGIC, statfs};
use rtnetlink::new_connection;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use std::collections::{HashMap, HashSet, hash_map::Entry};
use std::fs;
use std::io;
use std::mem;
use std::net::IpAddr;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{debug, info, warn};
use uuid::Uuid;

mod public_sockets;
use public_sockets::{PublicSockets, SOCKET_MAP_NAME};
mod flow_reclaim;
pub(super) use flow_reclaim::FLOW_RECORD_LOCK;
pub(in crate::network) use flow_reclaim::monotonic_ns;
use flow_reclaim::{FLOW_CLIENTS_MAP, FLOW_PORTS_MAP, FlowReclaimer, IDLE_PAUSE, RECLAIM_PROGRAM};
mod port_pressure;
use port_pressure::PortPressure;
pub(super) mod source_policies;
use super::source_keys::{SOURCE_PREFIXES_MAP, SOURCE_RULES_MAP};
use source_policies::{ServiceStopped, SourcePolicies, check_selected_manifest};

#[cfg(test)]
mod source_policy_tests;

// The publication types contain only integers and byte arrays, with explicit padding.
unsafe impl Pod for NodePortKey {}
unsafe impl Pod for NodePortEntry {}
unsafe impl Pod for NodePortEntry6 {}

unsafe impl Pod for NodePortPacketCounters {}
unsafe impl Pod for SourceSlot {}

const IPV4_VIP_MAP: &str = "NODEPORT_VIPS";
const IPV6_VIP_MAP: &str = "NODEPORT_VIPS_V6";

type SourceTable = Array<MapData, SourceSlot>;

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
/// Keep the resolved addresses, target port and interface together so the manager can
/// tell when a selector needs a new publication ID. Old flows must keep their original ID.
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
/// changes in a way that would make the old translation incorrect for future packets.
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

/// Find the private ports that no longer serve any public selector. Remove their request
/// and reply entries so a port that comes back with the same index cannot inherit them.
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

const REPLY_PATHS: &str = "NODEPORT_REPLY_PATHS";
unsafe impl Pod for ReplyPath {}

const BACKEND_TABLE_INDEX: &str = "NODEPORT_BACKENDS";

/// Keep both families' selectors and source addresses together during publication updates.
/// A selector can change families, so one update may change both sets of maps.
struct NodePortPinnedMaps {
    ipv4_vip_map: MapData,
    ipv6_vip_map: MapData,
    backend_tables: HashOfMaps<MapData, u64, BackendTable>,
    source_tables: HashOfMaps<MapData, u32, SourceTable>,
    reply_paths: MapData,
}

impl NodePortPinnedMaps {
    /// Open all maps required for one NodePort sync while preserving their owning file handles.
    fn open() -> Result<Self> {
        let base = map_pin_dir()?;
        let backend_tables = MapData::from_pin(base.join(BACKEND_TABLE_INDEX))
            .context("open NodePort backend table index")?;
        let backend_tables = HashOfMaps::try_from(Map::HashOfMaps(backend_tables))?;

        Ok(Self {
            ipv4_vip_map: open_map(&base, IPV4_VIP_MAP).context("open NODEPORT_VIPS map")?,
            ipv6_vip_map: open_map(&base, IPV6_VIP_MAP).context("open NODEPORT_VIPS_V6 map")?,
            backend_tables,
            reply_paths: open_map(&base, REPLY_PATHS).context("open NodePort reply paths")?,
            source_tables: HashOfMaps::try_from(Map::HashOfMaps(open_map(
                &base,
                SOURCE_TABLES_MAP,
            )?))
            .context("open NodePort source address tables")?,
        })
    }

    /// Return the underlying file descriptor for one pinned map.
    fn fd(map: &MapData) -> RawFd {
        map.fd().as_fd().as_raw_fd()
    }

    /// Retire the flows and release the backend table after the publication stops serving.
    fn retire_publication(
        &mut self,
        publication_id: u64,
        reclaimer: &mut FlowReclaimer,
    ) -> Result<()> {
        reclaimer.withdraw(publication_id);

        match self.backend_tables.remove(&publication_id) {
            Ok(()) | Err(MapError::KeyNotFound) => Ok(()),
            Err(MapError::SyscallError(err)) if err.io_error.kind() == io::ErrorKind::NotFound => {
                Ok(())
            }
            Err(err) => Err(err).context("withdraw NodePort backend table"),
        }
    }

    /// Delete one public selector from both family publication maps before flow cleanup runs.
    fn delete_public_selector_from_all_families(&self, selector: NodePortSelector) -> Result<()> {
        let key = selector.map_key();
        delete_elem(Self::fd(&self.ipv4_vip_map), &key)
            .context("withdraw IPv4 NodePort selector")?;
        delete_elem(Self::fd(&self.ipv6_vip_map), &key).context("withdraw IPv6 NodePort selector")
    }

    /// Prepare the shared request and reply paths. Return the interface whose entries
    /// must be removed if none of its public sockets can be published.
    async fn sync_source_endpoints(
        &mut self,
        network_id: Uuid,
        source: Option<&SourceEndpoint>,
        reclaimer: &FlowReclaimer,
        previous: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        desired: &HashMap<NodePortSelector, NodePortPublishedMapping>,
    ) -> Result<Option<u32>> {
        let overlay_index = if let Some(mapping) = desired.values().next() {
            let endpoint = source.context("missing private NodePort source endpoint")?;
            let first = endpoint
                .addresses
                .first()
                .context("missing installed source address")?;
            if desired
                .values()
                .any(|entry| entry.vip.is_ipv4() != first.is_ipv4())
            {
                return Err(anyhow!(
                    "no private source address for the publication family"
                ));
            }

            self.program_source_table(network_id, mapping.overlay_ifindex, endpoint, reclaimer)
                .await?;

            let reply = ReplyPath {
                host_ifindex: ifindex(&host_access_host_iface_name(network_id))?,
                host_mac: host_access_mac(network_id).await?,
                private_mac: endpoint.mac,
            };
            update_elem(
                Self::fd(&self.reply_paths),
                &mapping.overlay_ifindex,
                &reply,
            )
            .context("publish the host-access route for private endpoint replies")?;
            Some(mapping.overlay_ifindex)
        } else {
            None
        };

        for stale_index in stale_overlay_ifindices(previous, desired) {
            self.remove_source_endpoint(stale_index)?;
        }

        Ok(overlay_index)
    }

    /// Release the shared request and reply entries once the interface serves no public sockets.
    fn remove_source_endpoint(&mut self, index: u32) -> Result<()> {
        match self.source_tables.remove(&index) {
            Ok(()) | Err(MapError::KeyNotFound) => {}
            Err(MapError::SyscallError(err)) if err.io_error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("withdraw the NodePort source address table"),
        }
        delete_elem(Self::fd(&self.reply_paths), &index)
    }

    /// Build a complete address table and then replace the map reference. A first
    /// packet sees either the prior list or the new list with every slot installed.
    async fn program_source_table(
        &mut self,
        network_id: Uuid,
        index: u32,
        endpoint: &SourceEndpoint,
        reclaimer: &FlowReclaimer,
    ) -> Result<()> {
        let first = *endpoint
            .addresses
            .first()
            .context("missing installed source address")?;
        let mtu = host_access_mtu(network_id).await?;
        let count =
            u32::try_from(endpoint.addresses.len()).context("too many NodePort addresses")?;
        let header = SourceHeader {
            mac: endpoint.mac,
            tcp_mss: tcp_mss_for_family(mtu, NodePortIpFamily::from_ip(first))?,
            count,
            padding: [0; 4],
        };
        let addresses = endpoint
            .addresses
            .iter()
            .copied()
            .map(source_policies::source_address);
        if let Ok(table) = self.source_tables.get(&index, 0)
            && table
                .get(&0, 0)
                .is_ok_and(|slot| unsafe { slot.header == header })
            && (1..=count).zip(addresses.clone()).all(|(index, address)| {
                table
                    .get(&index, 0)
                    .is_ok_and(|slot| unsafe { slot.address == address })
            })
        {
            return Ok(());
        }

        let slots = count
            .checked_add(1)
            .context("too many NodePort address slots")?;
        let mut table = SourceTable::create(slots, SOURCE_TABLE_FLAGS)
            .context("create the NodePort source address table")?;
        table
            .set(0, SourceSlot { header }, 0)
            .context("write NodePort source metadata")?;
        for (index, address) in (1..=count).zip(addresses) {
            table
                .set(index, SourceSlot { address }, 0)
                .context("write a NodePort source address")?;
        }

        // A packet can acquire a translated port as soon as the table is visible.
        reclaimer.pin_ownership(&endpoint.publisher)?;
        endpoint
            .publisher
            .publish(network_id, index, &endpoint.addresses)?;
        self.source_tables
            .insert(index, &table, 0)
            .context("publish the NodePort source addresses")
    }

    /// Give the selector and the flow reclaimer the same backend table before admitting requests.
    fn publish(
        &mut self,
        network_id: Uuid,
        selector: NodePortSelector,
        mapping: NodePortPublishedMapping,
        reclaimer: &mut FlowReclaimer,
    ) -> Result<()> {
        let table = service_backend_table(network_id, mapping.vip)?;
        self.backend_tables
            .insert(mapping.publication_id, &table, 0)
            .context("publish NodePort backend table")?;
        reclaimer.publish(mapping.publication_id, &table, mapping.vip.is_ipv4())?;

        self.program_public_mapping(selector, mapping)
    }

    /// Program one public selector and clear the opposite-family selector if it existed.
    fn program_public_mapping(
        &self,
        selector: NodePortSelector,
        mapping: NodePortPublishedMapping,
    ) -> Result<()> {
        let key = selector.map_key();
        match (mapping.vip, mapping.node_ip) {
            (IpAddr::V4(_), IpAddr::V4(node_ip)) => {
                let value = NodePortEntry {
                    publication_id: mapping.publication_id,
                    target_port: mapping.vip_port.to_be(),
                    padding: [0; 2],
                    overlay_ifindex: mapping.overlay_ifindex,
                    node_ip: u32::from_ne_bytes(node_ip.octets()),
                    tail_padding: [0; 4],
                };
                update_elem(Self::fd(&self.ipv4_vip_map), &key, &value)
                    .with_context(|| format!("program IPv4 nodeport {}", selector.port))?;
                let _ = delete_elem(Self::fd(&self.ipv6_vip_map), &key);
                Ok(())
            }
            (IpAddr::V6(_), IpAddr::V6(node_ip)) => {
                let value = NodePortEntry6 {
                    publication_id: mapping.publication_id,
                    target_port: mapping.vip_port.to_be(),
                    padding: [0; 2],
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

/// Each overlay owns its reply filter. Dropping the link detaches that filter even while
/// other overlays continue using the same eBPF program.
struct ReplyHook {
    ifindex: u32,
    _link: SchedClassifierLink,
}

struct NodePortAttachment {
    // Aya keeps the public ingress links attached while this object is alive.
    _ingress: Ebpf,
    reply: Ebpf,
    reply_hooks: HashMap<Uuid, ReplyHook>,
    public_sockets: PublicSockets,
    source_policies: SourcePolicies,
    port_pressure: PortPressure,
}

impl NodePortAttachment {
    /// Close the socket before retiring its flows. Both packet hooks check socket
    /// ownership, so they stop forwarding even if a map removal fails.
    fn withdraw_publication(
        &mut self,
        network_id: Uuid,
        selector: NodePortSelector,
        mapping: NodePortPublishedMapping,
        maps: &mut NodePortPinnedMaps,
        reclaimer: &mut FlowReclaimer,
    ) {
        self.public_sockets
            .release(network_id, selector, mapping.node_ip);

        for removal in [
            self.source_policies.remove(selector, mapping.node_ip),
            maps.delete_public_selector_from_all_families(selector),
            maps.retire_publication(mapping.publication_id, reclaimer),
        ] {
            if let Err(error) = removal {
                warn!(
                    target: "network", %network_id, address = %mapping.node_ip, %selector.port, %selector.protocol,
                    "failed to finish withdrawing the NodePort publication: {error:#}"
                );
            }
        }
    }

    /// Remove the grant through the open rule map. If the kernel rejects that write, release
    /// the reservation so neither packet hook can forward traffic for this socket.
    fn revoke_source_rule(
        &mut self,
        network_id: Uuid,
        selector: NodePortSelector,
        address: IpAddr,
    ) -> Result<()> {
        if let Err(error) = self.source_policies.remove(selector, address) {
            if self.public_sockets.release(network_id, selector, address) {
                warn!(
                    target: "network", %network_id, %address, %selector.port, %selector.protocol,
                    "released the NodePort socket after its source rule could not be removed: {error:#}"
                );
            }
            return Err(error);
        }

        Ok(())
    }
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
    pending_source_endpoints: HashSet<Uuid>,
    source_endpoints: HashMap<Uuid, SourceEndpoint>,
    flow_reclaimer: Option<FlowReclaimer>,
    ports_by_network: HashMap<Uuid, HashMap<NodePortSelector, NodePortPublishedMapping>>,
    port_owner: HashMap<NodePortSelector, Uuid>,
    capacities: PublicMapCapacity,
    runtime_state: NodePortRuntimeState,
    last_error: Option<String>,
}

impl PlatformNodePortManager {
    /// Once the last socket is withdrawn, no packet can acquire or renew a translated port.
    pub(super) fn publications_withdrawn(&self) -> bool {
        self.attachment
            .as_ref()
            .is_none_or(|attachment| attachment.public_sockets.is_empty())
    }

    /// Keep the controller's current private endpoint for the next publication refresh.
    pub(super) fn set_source_endpoint(&mut self, network: Uuid, endpoint: Option<SourceEndpoint>) {
        if let Some(endpoint) = endpoint {
            self.pending_source_endpoints.remove(&network);
            self.source_endpoints.insert(network, endpoint);
        } else {
            self.source_endpoints.remove(&network);
        }
    }

    /// Reclaim a batch independently of discovery and tell the worker when to
    /// return. The reclaimer retains its place between batches.
    pub(super) fn reap_flows(&mut self) -> Result<Duration> {
        match &mut self.flow_reclaimer {
            Some(reclaimer) => reclaimer.reap(),
            None => Ok(IDLE_PAUSE),
        }
    }

    /// Explain an empty endpoint on inspection only when a public socket actually needs one.
    pub(super) fn awaiting_source(&self, network: Uuid) -> bool {
        self.pending_source_endpoints.contains(&network)
    }

    /// Return the number of source addresses each overlay needs. A new publication
    /// needs one address. A busy backend may need one more than it already has.
    pub(super) fn source_growth_requests(&mut self) -> Result<HashMap<Uuid, usize>> {
        let mut requested = if let Some(attachment) = &mut self.attachment {
            attachment
                .port_pressure
                .growth_requests(&attachment.reply_hooks, &self.source_endpoints)?
        } else {
            HashMap::new()
        };

        for &network in &self.pending_source_endpoints {
            requested.entry(network).or_insert(1);
        }

        Ok(requested)
    }

    /// Replace the installed address list without changing selector IDs or
    /// touching existing flows. If ingress was detached during installation,
    /// its next publication will install the updated table.
    pub(super) async fn publish_source_growth(
        &mut self,
        network: Uuid,
        endpoint: SourceEndpoint,
        started: std::time::Instant,
    ) -> Result<()> {
        if let Some(attachment) = &mut self.attachment
            && let Some(hook) = attachment.reply_hooks.get(&network)
        {
            NodePortPinnedMaps::open()?
                .program_source_table(
                    network,
                    hook.ifindex,
                    &endpoint,
                    self.flow_reclaimer
                        .as_ref()
                        .context("missing NodePort flow reclaimer")?,
                )
                .await?;
            attachment
                .port_pressure
                .record_activation(started.elapsed());
        }

        self.set_source_endpoint(network, Some(endpoint));
        Ok(())
    }

    /// Capture nodeport configuration from the global config for later attachment.
    pub(super) fn new(capacity: PublicMapCapacity) -> Self {
        let source_mode = config::nodeport_source_mode();
        let configured_iface = config::nodeport_iface();
        let configured_node_ip = config::nodeport_ip();
        let configured_advertise_addr = config::advertise_addr();
        let mut desired_enabled = config::nodeport_enabled();
        let initial_error = if desired_enabled
            && source_mode != config::NodePortSourceMode::SnatPublisher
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
            pending_source_endpoints: HashSet::new(),
            source_endpoints: HashMap::new(),
            flow_reclaimer: None,
            ports_by_network: HashMap::new(),
            port_owner: HashMap::new(),
            capacities: capacity,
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

    /// Recheck live grants when a refresh stops early. Discovery may fail before it knows
    /// which sockets to request. In that case the selected deployment still determines
    /// whether a previously installed rule can authorize traffic.
    pub(super) fn revoke_unconfirmed_source_rules(
        &mut self,
        network_id: Uuid,
        services: &ServiceRegistry,
        requested: Option<&HashMap<NodePortSelector, &NodePortMapping>>,
    ) -> HashSet<NodePortSelector> {
        let mut revoked = HashSet::new();
        let Some(previous) = self.ports_by_network.get(&network_id) else {
            return revoked;
        };
        let Some(attachment) = &mut self.attachment else {
            return revoked;
        };

        for (&selector, mapping) in previous {
            let Some(manifest) = attachment
                .source_policies
                .installed_manifest(selector, mapping.node_ip)
            else {
                continue;
            };

            let still_requested = requested.is_none_or(|entries| {
                entries
                    .get(&selector)
                    .is_some_and(|entry| entry.manifest.service_id == manifest.service_id)
            });
            if still_requested && check_selected_manifest(services, manifest).is_ok() {
                continue;
            }

            let _ = attachment.revoke_source_rule(network_id, selector, mapping.node_ip);
            revoked.insert(selector);
        }

        revoked
    }

    /// Reconcile one network's public sockets with discovery. Withdraw obsolete selectors
    /// before retiring their flows. Register each new socket once its forwarding path is ready.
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

        self.pending_source_endpoints.remove(&network_id);
        let mut publications = HashMap::with_capacity(entries.len());
        let mut requested = self.collect_desired_ports(network_id, entries, &mut publications);
        if let Err(error) = self
            .publish_ports(network_id, &mut requested, services, &mut publications)
            .await
        {
            self.revoke_unconfirmed_source_rules(network_id, services, Some(&requested));
            return Err(error);
        }

        Ok(publications)
    }

    /// Prepare the forwarding path and install the rules before publishing the selectors.
    async fn publish_ports(
        &mut self,
        network_id: Uuid,
        requested: &mut HashMap<NodePortSelector, &NodePortMapping>,
        services: &ServiceRegistry,
        publications: &mut NodePortPublications,
    ) -> Result<()> {
        let previous_mappings = self
            .ports_by_network
            .get(&network_id)
            .cloned()
            .unwrap_or_default();

        if self.attachment.is_none() && !requested.is_empty() {
            // Avoid attaching packet hooks for a service that stopped while discovery
            // was preparing its first publication.
            requested.retain(|selector, entry| {
                match check_selected_manifest(services, &entry.manifest) {
                    Ok(()) => true,
                    Err(error) if error.is::<ServiceStopped>() => {
                        publications.insert(*selector, Ok(NodePortPublication::ServiceStopped));
                        false
                    }
                    Err(error) => {
                        publications.insert(*selector, Err(format!("{error:#}")));
                        false
                    }
                }
            });
            if requested.is_empty() && previous_mappings.is_empty() {
                return Ok(());
            }
        }

        self.limit_new_publications(&previous_mappings, requested, publications);
        if requested.is_empty() && previous_mappings.is_empty() {
            // An earlier attempt may have attached the reply hook before publication failed.
            if let Some(attachment) = &mut self.attachment {
                attachment.reply_hooks.remove(&network_id);
            }
            self.report_publication_errors(publications);
            return Ok(());
        }

        // Withdrawal must work from the existing maps even if the public address is gone.
        let mut desired_mappings = if requested.is_empty() {
            HashMap::new()
        } else {
            let Some(overlay_index) = self.prepare_publication(network_id).await? else {
                // Withdraw stale access rules even while new sockets wait for an address.
                self.revoke_unconfirmed_source_rules(network_id, services, Some(requested));
                self.report_publication_errors(publications);

                for &selector in requested.keys() {
                    publications.insert(selector, Ok(NodePortPublication::AwaitingSource));
                }

                return Ok(());
            };

            self.resolve_publications(requested, overlay_index, publications)
                .await
        };
        let mut maps = NodePortPinnedMaps::open()?;
        self.assign_publication_ids(&previous_mappings, &mut desired_mappings)?;
        let reclaimer = self
            .flow_reclaimer
            .as_mut()
            .context("missing NodePort flow reclaimer")?;
        let mut socket_update = match self.attachment.as_mut() {
            Some(attachment) => {
                let update = attachment.public_sockets.stage(
                    network_id,
                    &mut desired_mappings,
                    publications,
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
        for (selector, mapping) in &stale_mappings {
            maps.delete_public_selector_from_all_families(*selector)?;
            maps.retire_publication(mapping.publication_id, reclaimer)?;
        }

        if let Some((attachment, _)) = &mut socket_update {
            for (selector, mapping) in &stale_mappings {
                let removal = attachment.revoke_source_rule(network_id, *selector, mapping.node_ip);

                // Closing the socket is enough to finish withdrawal. A replacement that
                // needs this same bind must retry before it can advertise the port.
                if desired_mappings
                    .get(selector)
                    .is_some_and(|next| next.node_ip == mapping.node_ip)
                {
                    removal?;
                }
            }
        }

        let prepared_overlay = maps
            .sync_source_endpoints(
                network_id,
                self.source_endpoints.get(&network_id),
                reclaimer,
                &previous_mappings,
                &desired_mappings,
            )
            .await?;

        if let Some((attachment, update)) = socket_update {
            update.clear_source_rules(&mut attachment.source_policies)?;

            let host_access = host_access_host_iface_name(network_id);
            let mut forwarding_errors = HashMap::new();

            for (&selector, entry) in requested.iter() {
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

                let result = match attachment.source_policies.install(
                    selector,
                    mapping.node_ip,
                    &entry.manifest,
                    services,
                    forwarding_error,
                ) {
                    Ok(publication) => Ok(publication),
                    Err(error) if error.is::<ServiceStopped>() => {
                        attachment.withdraw_publication(
                            network_id, selector, *mapping, &mut maps, reclaimer,
                        );
                        desired_mappings.remove(&selector);
                        Ok(NodePortPublication::ServiceStopped)
                    }
                    Err(error) => {
                        let address = std::net::SocketAddr::new(mapping.node_ip, selector.port);
                        if let Err(revoke_error) =
                            attachment.revoke_source_rule(network_id, selector, mapping.node_ip)
                        {
                            return Err(revoke_error).with_context(|| {
                                format!("withdraw the old rule for {address} after the update failed: {error:#}")
                            });
                        }

                        Err(format!(
                            "apply NodePort {} source rule for {address}: {error:#}",
                            selector.protocol
                        ))
                    }
                };
                publications.insert(selector, result);
            }

            desired_mappings.retain(|&selector, mapping| {
                let result = maps
                    .publish(network_id, selector, *mapping, reclaimer)
                    .and_then(|()| {
                        attachment
                            .public_sockets
                            .register(&update, selector, mapping.node_ip)
                    });
                let Err(error) = result else {
                    return true;
                };

                let address = std::net::SocketAddr::new(mapping.node_ip, selector.port);
                let message = format!(
                    "publish NodePort {} socket {address}: {error:#}",
                    selector.protocol
                );
                publications.insert(selector, Err(message));

                attachment
                    .withdraw_publication(network_id, selector, *mapping, &mut maps, reclaimer);
                false
            });

            attachment
                .public_sockets
                .commit(network_id, &desired_mappings, update);

            // Only published sockets need the overlay's shared source table and reply path.
            if desired_mappings.is_empty()
                && let Some(index) = prepared_overlay
            {
                maps.remove_source_endpoint(index)?;
            }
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
            if let Some(attachment) = &mut self.attachment {
                attachment.reply_hooks.remove(&network_id);
            }
        } else {
            self.ports_by_network.insert(network_id, desired_mappings);
        }
        if self.port_owner.is_empty() {
            self.detach_if_idle().await?;
        }

        if !self.report_publication_errors(publications) && self.attachment.is_some() {
            self.set_runtime_status(NodePortRuntimeState::Ready, None, "nodeport runtime ready");
        }
        Ok(())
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
                    Ok(NodePortPublication::ServiceStopped)
                    | Ok(NodePortPublication::AwaitingSource) => None,
                    Ok(NodePortPublication::Installed {
                        external_access_error,
                        ..
                    }) => external_access_error.as_deref(),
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

    /// Prepare the packet hooks and return the interface that carries backend replies.
    /// Return `None` while the controller prepares the first private source address.
    async fn prepare_publication(&mut self, network_id: Uuid) -> Result<Option<u32>> {
        if !self.ensure_runtime_capable().await? {
            let message = self
                .last_error
                .as_deref()
                .unwrap_or("nodeport runtime preflight failed");
            return Err(anyhow!("{message}"));
        }

        if !self.source_endpoints.contains_key(&network_id) {
            self.pending_source_endpoints.insert(network_id);
            return Ok(None);
        }

        if let Err(err) = self.ensure_attached().await {
            let message = format!("nodeport attach failed: {err:#}");
            self.degrade_runtime(message.clone(), "nodeport runtime degraded");
            return Err(anyhow!("{message}"));
        }

        if let Err(err) = self.ensure_reply_hook(network_id).await {
            let message = format!("attach private NodePort reply hook for {network_id}: {err:#}");
            self.degrade_runtime(message.clone(), "nodeport runtime degraded");
            return Err(anyhow!("{message}"));
        }

        let interface = crate::network::snat::bridge_interface(network_id);
        Ok(Some(ifindex(&interface)?))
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
        let available_slots = if projected_active_networks > self.capacities.endpoints as usize {
            0
        } else {
            (self.capacities.selectors as usize).saturating_sub(other_ports + retained_ports)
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
        if self.flow_reclaimer.is_some() {
            match self.read_flow_diagnostics() {
                Ok(diagnostics) => status.flow_diagnostics = Some(diagnostics),
                Err(error) => status.stats_error = Some(error.to_string()),
            }
        }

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
            active_host_networks: self
                .attachment
                .as_ref()
                .map_or(0, |attachment| attachment.reply_hooks.len()),
            vip_capacity: self.capacities.selectors as usize,
            host_capacity: self.capacities.endpoints as usize,
            flow_capacity: self.capacities.flows as usize,
            map_memory_bytes: self.capacities.memory_bytes,
            source_prefix_capacity: self.capacities.source_prefixes,
            flow_slot_bytes: if self.capacities.flows == 0 {
                0
            } else {
                PUBLIC_FLOW_SLOT_BYTES
            },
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

    /// Read cumulative events from both classifiers. Their difference gives the
    /// active flow count without walking the connection maps on every info request.
    fn read_flow_diagnostics(&self) -> Result<NodePortFlowDiagnostics> {
        let values = read_u64_percpu_array(flow_events::MAP_NAME, flow_events::COUNT as usize)?;
        let created_v4 = values[flow_events::CREATE_V4 as usize];
        let created_v6 = values[flow_events::CREATE_V6 as usize];
        let retired_v4 = values[flow_events::RETIRE_V4 as usize];
        let retired_v6 = values[flow_events::RETIRE_V6 as usize];
        let flow_retires = retired_v4.saturating_add(retired_v6);
        let reclaimed = values[flow_events::PORT_RECLAIMED as usize];

        Ok(NodePortFlowDiagnostics {
            ipv4_flow_pairs: created_v4.saturating_sub(retired_v4) as usize,
            ipv6_flow_pairs: created_v6.saturating_sub(retired_v6) as usize,
            flow_creates: created_v4.saturating_add(created_v6),
            flow_retires,
            retired_flows: flow_retires.saturating_sub(reclaimed),
            flow_map_insert_failures: values[flow_events::FLOW_MAP_INSERT_FAILURE as usize],
            port_range_full: values[flow_events::PORT_RANGE_FULL as usize],
            port_search_contention: values[flow_events::PORT_SEARCH_CONTENTION as usize],
            port_search_budget_exhausted: values[flow_events::PORT_SEARCH_BUDGET as usize],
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

    /// Attach public ingress and load the shared reply classifier for private endpoints.
    async fn ensure_attached(&mut self) -> Result<()> {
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
            return Ok(());
        }

        if self.attachment.is_some() {
            self.detach_attachment().await?;
        }
        let map_root = map_pin_dir()?;
        let ifindex = ifindex(&iface)?;
        ensure_clsact(&iface)?;

        // A prior process may have left a named classifier loaded with obsolete selectors.
        detach_tc(&iface, TcAttachType::Ingress, "nodeport_tc_ingress")?;
        detach_tc(&iface, TcAttachType::Egress, "nodeport_tc_egress")?;
        if iface != "lo" {
            detach_tc("lo", TcAttachType::Ingress, "nodeport_tc_ingress")?;
        }

        reset_nodeport_maps(&map_root, self.flow_reclaimer.is_some())
            .context("reset NodePort maps before binding sockets")?;

        let mut ingress = load_program("nodeport_tc_ingress", self.capacities)
            .context("load nodeport ingress")?;
        let public_sockets = PublicSockets::open(&mut ingress)?;
        let source_policies = SourcePolicies::open(&mut ingress)?;
        let mut new_reclaimer = None;
        let reclaimer = match &self.flow_reclaimer {
            Some(existing) => {
                existing.verify_ownership_map(&ingress)?;
                existing
            }
            None => new_reclaimer.insert(FlowReclaimer::open(&mut ingress, &map_root)?),
        };
        let port_pressure = PortPressure::open(&mut ingress)?;
        let reply = load_program("nodeport_tc_egress", self.capacities)
            .context("load nodeport reply classifier")?;
        reclaimer.verify_ownership_map(&reply)?;

        let program = load_classifier(&mut ingress, "nodeport_tc_ingress")?;
        attach_tc(program, &iface, TcAttachType::Ingress).context("attach nodeport ingress tc")?;
        if iface != "lo"
            && let Err(err) =
                ensure_clsact("lo").and_then(|()| attach_tc(program, "lo", TcAttachType::Ingress))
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
            _ingress: ingress,
            reply,
            reply_hooks: HashMap::new(),
            public_sockets,
            source_policies,
            port_pressure,
        });
        if let Some(reclaimer) = new_reclaimer {
            self.flow_reclaimer = Some(reclaimer);
        }

        self.attached_iface = Some(iface.clone());
        self.attached_node_ip = Some(node_ip);
        Ok(())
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

    /// Intercept replies at the bridge-side egress hook before they enter the private namespace.
    async fn ensure_reply_hook(&mut self, network_id: Uuid) -> Result<()> {
        let Some(attachment) = self.attachment.as_mut() else {
            return Ok(());
        };

        let iface = crate::network::snat::bridge_interface(network_id);
        let index = ifindex(&iface)?;
        if attachment
            .reply_hooks
            .get(&network_id)
            .is_some_and(|hook| hook.ifindex == index)
        {
            return Ok(());
        }

        let host_access = host_access_host_iface_name(network_id);
        configure_host_access_sysctls(&host_access)
            .with_context(|| format!("configure NodePort host access on {host_access}"))?;
        ensure_clsact(&iface)?;

        // A previous process may have left a netlink filter on this interface. Remove it
        // before installing the reply program that uses this publisher's flow maps.
        attachment.reply_hooks.remove(&network_id);
        detach_tc(&iface, TcAttachType::Egress, "nodeport_tc_egress")?;
        let program = load_classifier(&mut attachment.reply, "nodeport_tc_egress")?;
        let id = attach_tc(program, &iface, TcAttachType::Egress)
            .context("attach NodePort private endpoint egress")?;
        let link = program.take_link(id)?;
        attachment.reply_hooks.insert(
            network_id,
            ReplyHook {
                ifindex: index,
                _link: link,
            },
        );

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

/// Require a live interface before NodePort can attach a packet hook or forward traffic.
fn ifindex(ifname: &str) -> Result<u32> {
    interface_index(ifname)?.with_context(|| format!("interface {ifname} not found"))
}

/// Read the host-access MAC so a local reply can enter the host as an addressed frame.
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

/// Read the overlay MTU from host-access. The private endpoint uses the same MTU,
/// so this also bounds the segments a translated connection can send over it.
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

/// Convert the overlay MTU into the per-family TCP MSS ceiling programmed into BPF maps.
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
    capacities: PublicMapCapacity,
) {
    let vip_capacity = capacities.selectors;
    let host_capacity = capacities.endpoints;
    let flow_capacity = capacities.flows;

    for map_name in [IPV4_VIP_MAP, IPV6_VIP_MAP] {
        loader.map_max_entries(map_name, vip_capacity);
    }

    // A selector change can hold both the old and new public socket until the maps agree.
    loader.map_max_entries(SOCKET_MAP_NAME, vip_capacity.saturating_mul(2));
    loader.map_max_entries(SOURCE_RULES_MAP, vip_capacity);
    loader.map_max_entries(SOURCE_PREFIXES_MAP, capacities.source_prefixes);
    loader.map_max_entries(BACKEND_TABLE_INDEX, vip_capacity);
    loader.map_max_entries(REPLY_PATHS, host_capacity);
    loader.map_max_entries(FLOW_CLIENTS_MAP, flow_capacity);

    // Closed flows release their client slots but keep reserving translated ports.
    // Give those records their own space so they cannot make the active limit smaller.
    let reverse_capacity = flow_capacity.saturating_mul(4).max(256);
    loader.map_max_entries(FLOW_PORTS_MAP, reverse_capacity);
    loader.map_max_entries(PORT_PAGES_MAP, reverse_capacity);
    loader.map_max_entries(SOURCE_TABLES_MAP, host_capacity);
    loader.map_max_entries(PORT_PRESSURE_MAP, reverse_capacity);
}

/// Load a tc program from embedded bytecode or an explicit BPF artifact override.
fn load_program(name: &str, capacities: PublicMapCapacity) -> Result<Ebpf> {
    let resolver = ArtifactResolver::new();
    let object = resolver
        .resolve(name)
        .with_context(|| format!("resolve nodeport artifact {name}"))?;
    let map_pin_path = map_pin_dir()?;
    let loopback_ifindex;
    let mut loader = EbpfLoader::new();
    loader.default_map_pin_directory(&map_pin_path);
    for name in [
        SOURCE_RULES_MAP,
        SOURCE_PREFIXES_MAP,
        SOCKET_MAP_NAME,
        BACKEND_TABLE_INDEX,
        FLOW_CLIENTS_MAP,
        FLOW_PORTS_MAP,
        PORT_PAGES_MAP,
        PORT_PRESSURE_MAP,
        SOURCE_TABLES_MAP,
        flow_events::MAP_NAME,
    ] {
        loader.map_pin_path(name, map_pin_path.join(name));
    }
    if name == "nodeport_tc_ingress" {
        loopback_ifindex = ifindex("lo")?;
        loader.override_global("NODEPORT_LOOPBACK_IFINDEX", &loopback_ifindex, true);
    }

    configure_nodeport_loader_capacities(&mut loader, capacities);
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

/// Load the classifier once so the same program can attach to multiple interfaces.
fn load_classifier<'a>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut SchedClassifier> {
    let program = bpf
        .program_mut(name)
        .with_context(|| format!("find NodePort classifier {name}"))?;
    let tc: &mut SchedClassifier = program.try_into()?;
    match tc.load() {
        Ok(()) | Err(ProgramError::AlreadyLoaded) => Ok(tc),
        Err(error) => Err(error.into()),
    }
}

/// Use a named netlink filter so a new publisher can remove it after a daemon crash.
fn attach_tc(
    program: &mut SchedClassifier,
    iface: &str,
    attach_type: TcAttachType,
) -> Result<SchedClassifierLinkId> {
    Ok(program.attach_with_options(
        iface,
        attach_type,
        TcAttachOptions::Netlink(NlOptions::default()),
    )?)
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
    let path = PathBuf::from(super::MAP_DIRECTORY);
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

/// Remove pinned nodeport maps so new layouts can be loaded atomically.
fn reset_nodeport_maps(root: &Path, preserve_flow_maps: bool) -> Result<()> {
    let maps = [
        "NODEPORT_FWD",
        "NODEPORT_FWD_V6",
        "NODEPORT_REV",
        "NODEPORT_REV_V6",
        "NODEPORT_VIPS",
        "NODEPORT_VIPS_V6",
        "NODEPORT_RETURNS",
        "NODEPORT_RETURNS_V6",
        "NODEPORT_PORT_POOLS",
        REPLY_PATHS,
        "NODEPORT_HOST",
        "NODEPORT_HOST_V6",
        "NODEPORT_TC_INGRESS_STATS",
        "NODEPORT_TC_INGRESS_DROP_REASONS",
        "NODEPORT_TC_EGRESS_STATS",
        flow_events::MAP_NAME,
        SOURCE_RULES_MAP,
        SOURCE_PREFIXES_MAP,
        SOCKET_MAP_NAME,
        BACKEND_TABLE_INDEX,
        FLOW_CLIENTS_MAP,
        FLOW_PORTS_MAP,
        PORT_PAGES_MAP,
        PORT_PRESSURE_MAP,
        SOURCE_TABLES_MAP,
        RECLAIM_PROGRAM,
    ];

    for name in maps {
        // A reattach in this process can still use the same private address. The
        // ownership records and their counters must stay together during that reattach.
        if preserve_flow_maps
            && matches!(
                name,
                FLOW_CLIENTS_MAP | FLOW_PORTS_MAP | PORT_PAGES_MAP | flow_events::MAP_NAME
            )
        {
            continue;
        }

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
