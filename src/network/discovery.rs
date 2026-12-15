use crate::ingress::registry::IngressPoolRegistry;
use crate::ingress::types::IngressPoolSpecValue;
use crate::network::allocator::{OverlayIpFamily, parse_overlay_cidr};
#[cfg(target_os = "linux")]
use crate::network::attachment::host_access_host_iface_name;
use crate::network::attachment::{bridge_name, vxlan_name};
use crate::network::bpf::{NetworkBpfManager, NetworkInterfaceContext};
use crate::network::claims::ServiceVip;
use crate::network::lb::{BackendAddress, BpfLoadBalancer};
use crate::network::nodeport::{
    AppliedSourcePolicy, NodePortManager, NodePortManifest, NodePortMapping, NodePortProtocol,
    NodePortPublication, NodePortPublications, NodePortSelector,
};
use crate::network::registry::NetworkRegistry;
use crate::network::types::{
    NetworkAttachmentValue, NetworkDriver, NetworkServiceDependencyRequirement, NetworkSpecValue,
};
use crate::registry::Registry;
use crate::scheduler::placement::PlacementNode;
use crate::services::registry::ServiceRegistry;
use crate::services::types::{
    PublicIngressPolicy, ServicePortProtocol, ServiceReadinessProbe, ServiceReadinessProbeKind,
    ServiceSpecValue, ServiceStatus,
};
use crate::store::replicated::workloads::WorkloadStore;
use crate::workload::model::WorkloadPhase;
use crate::workload::model::{WorkloadValue, select_best_workload_value};
use ::mantissa_health::{HealthMonitor, Status as HealthStatus};
use anyhow::{Context, Result, bail};
use blake3::Hasher;
use hickory_proto::op::{Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use mantissa_store::uuid_key::UuidKey;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex as AsyncMutex, watch};
use tokio::task::JoinHandle;
use tokio::time;
use tracing::{debug, info, warn};
use uuid::Uuid;

mod dns;
mod health;
mod vip;

use self::dns::spawn_dns_server;
use self::health::{
    BackendHealth, evaluate_backend_health, filter_cached_backends, nodeport_protocol,
    normalize_backend_selection, reconcile_service_health_cache,
};
#[cfg(test)]
use self::health::{
    HealthEntry, HealthState, readiness_recheck_after, select_backends_for_active_probe,
};
use self::vip::{
    apply_public_endpoint_observations, reconcile_host_vip_neighbors, sync_service_vip_for_backends,
};

/// DNS suffix served by Mantissa's in-network service resolver.
const SERVICE_ZONE_SUFFIX: &str = "svc.mantissa";
/// DNS TTL for service answers; keep it short so publication changes drain quickly.
const SERVICE_TTL_SECS: u32 = 5;
/// Background interval used to refresh VIP, NodePort, and DNS-derived publication state.
const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
/// Keep cached health around for roughly one DNS TTL to avoid stale blackholes.
#[cfg(test)]
const HEALTH_CACHE_STALE_AFTER: Duration = Duration::from_secs(SERVICE_TTL_SECS as u64);
/// Bound how many already-healthy endpoints discovery rechecks on one refresh tick.
///
/// Unknown and unhealthy endpoints are always reprobed as soon as they become eligible because
/// readiness-enabled services must not route traffic to them until they pass. This limit only
/// applies to steady-state spot-checking of endpoints that are already known healthy.
const MAX_HEALTHY_READINESS_RECHECKS_PER_REFRESH: usize = 2;
/// Slow down steady-state rechecks for backends that are already known healthy.
///
/// Once a backend is admitted into discovery, local liveness and peer health cover the common hard
/// failure cases. Discovery readiness only needs to spot softer "temporarily not ready" conditions,
/// so healthy endpoints are spot-checked on a much slower cadence.
const HEALTHY_READINESS_RECHECK_FLOOR: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct ServiceDiscovery {
    registry: NetworkRegistry,
    cluster_registry: Registry,
    ingress_pools: IngressPoolRegistry,
    workloads: WorkloadStore,
    services: ServiceRegistry,
    bpf: NetworkBpfManager,
    health_monitor: Arc<HealthMonitor>,
    local_node_id: Uuid,
    /// LocalSet-bound DNS server handles keyed by network id.
    ///
    /// Discovery server tasks are spawned with `spawn_local` because the store-backed refresh path
    /// is intentionally local-executor-bound. The `Arc` lets cloned `ServiceDiscovery` values share
    /// one runtime map; it is not used to move the handles across worker threads.
    servers: DnsServerMap,
    load_balancer: Arc<AsyncMutex<ServiceLoadBalancer>>,
    health: Arc<AsyncMutex<BackendHealth>>,
    dns_port: u16,
    bpf_lb: Option<BpfLoadBalancer>,
    nodeport: NodePortManager,
    missing_lb_maps: Arc<AsyncMutex<HashSet<Uuid>>>,
    public_endpoints: Arc<AsyncMutex<HashMap<PublicEndpointKey, PublicEndpointSnapshot>>>,
}

type DnsServerMap = Arc<AsyncMutex<HashMap<Uuid, DnsServerHandle>>>;

/// Build the shared local DNS runtime map used by cloned discovery handles.
#[allow(clippy::arc_with_non_send_sync)]
fn new_dns_server_map() -> DnsServerMap {
    Arc::new(AsyncMutex::new(HashMap::new()))
}

/// Construction inputs shared by production and tests for service discovery.
pub struct ServiceDiscoveryInit {
    pub registry: NetworkRegistry,
    pub cluster_registry: Registry,
    pub ingress_pools: IngressPoolRegistry,
    pub workloads: WorkloadStore,
    pub services: ServiceRegistry,
    pub bpf: NetworkBpfManager,
    pub health_monitor: Arc<HealthMonitor>,
    pub local_node_id: Uuid,
}

struct DnsServerHandle {
    resolver_ip: IpAddr,
    runtime: DiscoveryRuntime,
    shutdown: Option<watch::Sender<bool>>,
    task: JoinHandle<()>,
}

/// Shared per-network discovery state used by DNS queries and background refreshes.
///
/// Discovery serves one overlay network through two concurrent paths: DNS query handling and the
/// periodic refresh loop. Bundling the stable network-scoped dependencies here keeps those paths
/// on one source of truth and avoids long helper argument lists.
#[derive(Clone)]
struct DiscoveryRuntime {
    registry: NetworkRegistry,
    cluster_registry: Registry,
    ingress_pools: IngressPoolRegistry,
    workloads: WorkloadStore,
    services: ServiceRegistry,
    bpf: NetworkBpfManager,
    network_id: Uuid,
    network_name: String,
    local_node_id: Uuid,
    load_balancer: Arc<AsyncMutex<ServiceLoadBalancer>>,
    health: Arc<AsyncMutex<BackendHealth>>,
    health_monitor: Arc<HealthMonitor>,
    backend_catalog: Arc<AsyncMutex<NetworkBackendCatalog>>,
    publication: Arc<AsyncMutex<PublicationState>>,
    published_vips: Arc<parking_lot::RwLock<HashSet<IpAddr>>>,
    bpf_lb: Option<BpfLoadBalancer>,
    nodeport: NodePortManager,
    missing_lb_maps: Arc<AsyncMutex<HashSet<Uuid>>>,
    public_endpoints: Arc<AsyncMutex<HashMap<PublicEndpointKey, PublicEndpointSnapshot>>>,
    host_vip_neighbors: Arc<AsyncMutex<HashSet<IpAddr>>>,
}

/// One lock orders refreshes and teardown. An active publisher remembers the last
/// NodePort failure so retries keep reporting readiness without repeating the warning.
enum PublicationState {
    Active { last_nodeport_error: Option<String> },
    Stopped,
}

/// Stable key for one node-local public endpoint publication row.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct PublicEndpointKey {
    pub service_id: Uuid,
    pub template_name: String,
    pub public_port: u16,
    pub protocol: NodePortProtocol,
    pub node_id: Uuid,
}

/// Operator-facing publication mode for one public endpoint snapshot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PublicEndpointIngressMode {
    AllNodes,
    TaskNodes,
    IngressPool { pool: String },
}

/// Node-local derived view describing whether this node is a public LB target.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicEndpointSnapshot {
    pub key: PublicEndpointKey,
    pub network_id: Uuid,
    pub node_ip: Option<IpAddr>,
    pub ingress: PublicEndpointIngressMode,
    pub ready: bool,
    pub generation: u64,
    pub detail: Option<String>,
    pub applied_source_policy: Option<AppliedSourcePolicy>,
}

/// Cached backend-resolution metadata for one network, invalidated by store generations and
/// health state changes.
struct NetworkBackendCatalog {
    attachment_generation: u64,
    workload_generation: u64,
    service_generation: u64,
    peer_generation: u64,
    cluster_peer_generation: u64,
    ingress_pool_generation: u64,
    health_fingerprint: u64,
    /// Service-template catalog entries keyed by `<template>.<service>` in DNS-normalized form.
    services: HashMap<String, ServiceBackendCatalogEntry>,
}

impl Default for NetworkBackendCatalog {
    /// Build one backend catalog that always forces an initial refresh.
    ///
    /// Store change clocks restart from zero when a node boots from persisted
    /// state. Using impossible sentinel generations here guarantees the first
    /// discovery refresh rebuilds the backend catalog instead of incorrectly
    /// treating an empty catalog as already current.
    fn default() -> Self {
        Self {
            attachment_generation: u64::MAX,
            workload_generation: u64::MAX,
            service_generation: u64::MAX,
            peer_generation: u64::MAX,
            cluster_peer_generation: u64::MAX,
            ingress_pool_generation: u64::MAX,
            health_fingerprint: u64::MAX,
            services: HashMap::new(),
        }
    }
}

/// One service entry in the backend catalog.
#[derive(Clone)]
struct ServiceBackendCatalogEntry {
    service_id: Uuid,
    service_epoch: u64,
    manifest_id: Uuid,
    public_source_cidrs: Arc<[String]>,
    template_name: String,
    discovery_name: String,
    candidates: Vec<BackendAddress>,
    local_candidates: Vec<BackendAddress>,
    readiness: Option<ServiceReadinessProbe>,
    expose_to_host: bool,
    public_port: Option<u16>,
    public_ingress: PublicIngressPolicy,
    ingress_pool_publication: Option<IngressPoolPublicationState>,
    public_target_port: Option<u16>,
    public_protocols: Vec<NodePortProtocol>,
}

/// Derived ingress-pool publication state for one service template on this node.
#[derive(Clone, Debug, PartialEq, Eq)]
struct IngressPoolPublicationState {
    selected_local: bool,
    ready: bool,
    detail: Option<String>,
}

/// Refresh result for one discoverable service label, including public endpoint status.
struct ServiceRefreshResult {
    nodeport_mappings: Vec<NodePortMapping>,
    public_endpoint: Option<PublicEndpointObservation>,
    host_vip: Option<IpAddr>,
}

/// Describes whether discovery could request NodePort publication for a template's protocols.
#[derive(Clone, Debug)]
struct PublicEndpointObservation {
    service_id: Uuid,
    service_epoch: u64,
    template_name: String,
    network_id: Uuid,
    node_id: Uuid,
    port: u16,
    protocols: Vec<NodePortProtocol>,
    ingress: PublicEndpointIngressMode,
    requested: bool,
    detail: Option<String>,
}

/// Convert a service public-ingress policy into the compact endpoint-view mode.
fn public_endpoint_ingress_mode(policy: &PublicIngressPolicy) -> PublicEndpointIngressMode {
    match policy {
        PublicIngressPolicy::AllNodes => PublicEndpointIngressMode::AllNodes,
        PublicIngressPolicy::TaskNodes => PublicEndpointIngressMode::TaskNodes,
        PublicIngressPolicy::IngressPool { pool } => PublicEndpointIngressMode::IngressPool {
            pool: pool.trim().to_string(),
        },
    }
}

/// Build the template's publication request or record why discovery could not make it.
fn public_endpoint_observation(
    runtime: &DiscoveryRuntime,
    service: &ServiceBackendCatalogEntry,
    requested: bool,
    detail: Option<String>,
) -> Option<PublicEndpointObservation> {
    let port = service.public_port?;
    Some(PublicEndpointObservation {
        service_id: service.service_id,
        service_epoch: service.service_epoch,
        template_name: service.template_name.clone(),
        network_id: runtime.network_id,
        node_id: runtime.local_node_id,
        port,
        protocols: service.public_protocols.clone(),
        ingress: public_endpoint_ingress_mode(&service.public_ingress),
        requested,
        detail,
    })
}

/// Replace this network's derived public endpoint rows with the latest refresh observations.
async fn replace_public_endpoint_snapshots(
    runtime: &DiscoveryRuntime,
    snapshots: Vec<PublicEndpointSnapshot>,
) {
    let mut guard = runtime.public_endpoints.lock().await;
    guard.retain(|_, snapshot| snapshot.network_id != runtime.network_id);
    for snapshot in snapshots {
        guard.insert(snapshot.key.clone(), snapshot);
    }
}

/// Report the address and policy NodePort actually installed. Omit an endpoint if
/// the service stopped after discovery selected it for publication.
fn public_endpoint_snapshot_for_protocol(
    observation: &PublicEndpointObservation,
    protocol: NodePortProtocol,
    publications: &Result<NodePortPublications, String>,
) -> Option<PublicEndpointSnapshot> {
    let mut snapshot = PublicEndpointSnapshot {
        key: PublicEndpointKey {
            service_id: observation.service_id,
            template_name: observation.template_name.clone(),
            public_port: observation.port,
            protocol,
            node_id: observation.node_id,
        },
        network_id: observation.network_id,
        node_ip: None,
        ingress: observation.ingress.clone(),
        ready: false,
        generation: observation.service_epoch,
        detail: observation.detail.clone(),
        applied_source_policy: None,
    };

    if !observation.requested {
        return Some(snapshot);
    }

    let selector = NodePortSelector::new(observation.port, protocol);
    let result = match publications {
        Ok(outcomes) => match outcomes.get(&selector) {
            Some(Ok(publication)) => Ok(publication),
            Some(Err(error)) => Err(error.as_str()),
            None => Err("the NodePort manager did not report a publication result"),
        },
        Err(error) => Err(error.as_str()),
    };

    match result {
        Ok(NodePortPublication::ServiceStopped) => return None,
        Ok(NodePortPublication::AwaitingSource) => {
            snapshot.detail = Some(format!(
                "template '{}' public port {} {protocol} is waiting for a private NodePort source address",
                observation.template_name, observation.port
            ));
        }
        Ok(NodePortPublication::Installed {
            node_ip,
            generation,
            source_policy,
            external_access_error,
        }) => {
            snapshot.node_ip = Some(*node_ip);
            snapshot.generation = *generation;
            snapshot.applied_source_policy = Some(source_policy.clone());

            if let Some(error) = external_access_error {
                snapshot.detail = Some(format!(
                    "template '{}' public port {} {protocol} only accepts local clients: {error}",
                    observation.template_name, observation.port
                ));
            } else {
                snapshot.ready = true;
            }
        }
        Err(error) => {
            snapshot.detail = Some(format!(
                "template '{}' public port {} {protocol} could not publish NodePort: {error}",
                observation.template_name, observation.port
            ));
        }
    }

    Some(snapshot)
}

/// Order public endpoint snapshots deterministically for stable API and diagnostic output.
fn compare_public_endpoint_snapshots(
    left: &PublicEndpointSnapshot,
    right: &PublicEndpointSnapshot,
) -> std::cmp::Ordering {
    left.key
        .service_id
        .cmp(&right.key.service_id)
        .then_with(|| left.key.template_name.cmp(&right.key.template_name))
        .then_with(|| left.key.public_port.cmp(&right.key.public_port))
        .then_with(|| {
            nodeport_protocol_rank(left.key.protocol)
                .cmp(&nodeport_protocol_rank(right.key.protocol))
        })
        .then_with(|| left.key.node_id.cmp(&right.key.node_id))
}

/// Assign a compact sort rank to NodePort protocols for endpoint snapshot ordering.
fn nodeport_protocol_rank(protocol: NodePortProtocol) -> u8 {
    match protocol {
        NodePortProtocol::Tcp => 0,
        NodePortProtocol::Udp => 1,
    }
}

/// Backend resolver output split into global candidates and candidates local to this node.
#[derive(Default)]
struct ResolvedServiceBackends {
    candidates: Vec<BackendAddress>,
    local_candidates: Vec<BackendAddress>,
}

impl ServiceDiscovery {
    /// Build service discovery with the default DNS bind port (53).
    pub fn new(init: ServiceDiscoveryInit) -> Self {
        Self::new_with_dns_port(init, 53)
    }

    /// Builds a resolver on the requested port with the node's overlay load balancer.
    pub fn new_with_dns_port(init: ServiceDiscoveryInit, dns_port: u16) -> Self {
        let lb = BpfLoadBalancer::with_capacity(init.bpf.capacity().overlay);
        Self::with_load_balancer(init, dns_port, Some(lb))
    }

    /// Runs DNS and backend health checks in tests that have no kernel VIP maps.
    #[cfg(any(test, feature = "testkit"))]
    pub fn without_kernel_vips(init: ServiceDiscoveryInit, dns_port: u16) -> Self {
        Self::with_load_balancer(init, dns_port, None)
    }

    /// Shares the chosen VIP load balancer across all resolver runtimes on this node.
    fn with_load_balancer(
        init: ServiceDiscoveryInit,
        dns_port: u16,
        bpf_lb: Option<BpfLoadBalancer>,
    ) -> Self {
        let ServiceDiscoveryInit {
            registry,
            cluster_registry,
            ingress_pools,
            workloads,
            services,
            bpf,
            health_monitor,
            local_node_id,
        } = init;
        let capacity = bpf.capacity();
        Self {
            registry,
            cluster_registry,
            ingress_pools,
            workloads,
            services,
            bpf,
            health_monitor,
            local_node_id,
            servers: new_dns_server_map(),
            load_balancer: Arc::new(AsyncMutex::new(ServiceLoadBalancer::default())),
            health: Arc::new(AsyncMutex::new(BackendHealth::default())),
            dns_port,
            bpf_lb,
            nodeport: NodePortManager::new(capacity.public),
            missing_lb_maps: Arc::new(AsyncMutex::new(HashSet::new())),
            public_endpoints: Arc::new(AsyncMutex::new(HashMap::new())),
        }
    }

    /// Return the shared NodePort manager used by discovery so other local diagnostics can inspect it.
    pub fn nodeport_manager(&self) -> NodePortManager {
        self.nodeport.clone()
    }

    /// Read the overlay capacity and occupancy from this node's load balancer.
    pub(super) fn load_balancer_status(&self) -> super::lb::LoadBalancerStatus {
        self.bpf_lb
            .as_ref()
            .map(BpfLoadBalancer::status)
            .unwrap_or_default()
    }

    /// Return the current node-local public endpoint snapshots sorted for stable diagnostics.
    pub async fn public_endpoint_snapshots(&self) -> Vec<PublicEndpointSnapshot> {
        let guard = self.public_endpoints.lock().await;
        let mut snapshots = guard.values().cloned().collect::<Vec<_>>();
        snapshots.sort_by(compare_public_endpoint_snapshots);
        snapshots
    }

    /// Build the network-scoped runtime bundle shared by one resolver socket and refresh loop.
    fn build_runtime(
        &self,
        network_id: Uuid,
        network_name: String,
        backend_catalog: Arc<AsyncMutex<NetworkBackendCatalog>>,
    ) -> DiscoveryRuntime {
        DiscoveryRuntime {
            registry: self.registry.clone(),
            cluster_registry: self.cluster_registry.clone(),
            ingress_pools: self.ingress_pools.clone(),
            workloads: self.workloads.clone(),
            services: self.services.clone(),
            bpf: self.bpf.clone(),
            network_id,
            network_name,
            local_node_id: self.local_node_id,
            load_balancer: self.load_balancer.clone(),
            health: self.health.clone(),
            health_monitor: self.health_monitor.clone(),
            backend_catalog,
            publication: Arc::new(AsyncMutex::new(PublicationState::Active {
                last_nodeport_error: None,
            })),
            published_vips: Arc::default(),
            bpf_lb: self.bpf_lb.clone(),
            nodeport: self.nodeport.clone(),
            missing_lb_maps: self.missing_lb_maps.clone(),
            public_endpoints: self.public_endpoints.clone(),
            host_vip_neighbors: Arc::new(AsyncMutex::new(HashSet::new())),
        }
    }

    /// Start or update the DNS resolver and service publication runtime for one overlay network.
    pub async fn ensure_network(
        &self,
        spec: &NetworkSpecValue,
        resolver_ip: Option<IpAddr>,
    ) -> Result<()> {
        let Some(resolver_ip) = resolver_ip else {
            self.teardown_network(spec.id).await?;
            return Ok(());
        };

        {
            let guard = self.servers.lock().await;
            if let Some(existing) = guard.get(&spec.id)
                && existing.resolver_ip == resolver_ip
                && !existing.task.is_finished()
            {
                return Ok(());
            }
        }

        self.teardown_network(spec.id).await?;

        let backend_catalog = Arc::new(AsyncMutex::new(NetworkBackendCatalog::default()));
        let runtime = self.build_runtime(spec.id, spec.name.clone(), backend_catalog);
        let server = spawn_dns_server(runtime, resolver_ip, self.dns_port).await?;

        let mut guard = self.servers.lock().await;
        guard.insert(spec.id, server);
        Ok(())
    }

    /// Refresh one network's current discovery-derived dataplane state immediately.
    ///
    /// Network reconciliation calls this after (re)starting the per-network
    /// listener so public publication and VIP programming can be rebuilt from
    /// the latest durable stores without waiting for the next background tick.
    pub async fn refresh_network(&self, network_id: Uuid) -> Result<()> {
        let runtime = {
            let guard = self.servers.lock().await;
            guard.get(&network_id).map(|server| server.runtime.clone())
        };
        let Some(runtime) = runtime else {
            return Ok(());
        };

        refresh_network_services(&runtime).await
    }

    /// Wait for the current refresh to finish and hold subsequent refreshes until the guard drops.
    #[cfg(feature = "testkit")]
    pub(crate) async fn pause_publication(&self, network_id: Uuid) -> Result<impl Drop> {
        let publication = {
            let servers = self.servers.lock().await;
            let server = servers
                .get(&network_id)
                .context("missing discovery listener")?;
            Arc::clone(&server.runtime.publication)
        };

        let guard = publication.lock_owned().await;
        if matches!(*guard, PublicationState::Stopped) {
            bail!("discovery has stopped publishing for network {network_id}");
        }
        Ok(guard)
    }

    /// Return whether this node has an active local resolver runtime for one network.
    pub async fn has_network_runtime(&self, network_id: Uuid) -> bool {
        let guard = self.servers.lock().await;
        guard
            .get(&network_id)
            .is_some_and(|server| !server.task.is_finished())
    }

    /// Read the address the running DNS listener is still serving during a migration check.
    pub(crate) async fn local_resolver_address(&self, network_id: Uuid) -> Option<IpAddr> {
        self.servers
            .lock()
            .await
            .get(&network_id)
            .filter(|server| !server.task.is_finished())
            .map(|server| server.resolver_ip)
    }

    /// Read programmed VIPs while the caller has paused address writes for this network.
    pub(crate) async fn programmed_vips(&self, network_id: Uuid) -> Result<Vec<IpAddr>> {
        let Some(lb) = &self.bpf_lb else {
            return Ok(Vec::new());
        };
        let mut addresses = lb.programmed_vips(network_id)?;
        let neighbors = self
            .servers
            .lock()
            .await
            .get(&network_id)
            .map(|server| server.runtime.host_vip_neighbors.clone());
        if let Some(neighbors) = neighbors {
            addresses.extend(neighbors.lock().await.iter().copied());
        }

        Ok(addresses)
    }

    /// Refresh local discovery and return whether one service dependency has routable backends.
    ///
    /// Target-side scheduler admission calls this after network realization. Returning false means
    /// either the local resolver runtime is not started yet or its current catalog cannot serve at
    /// least one backend for the requested service template.
    pub async fn service_dependency_ready(
        &self,
        requirement: &NetworkServiceDependencyRequirement,
        require_local_runtime: bool,
    ) -> Result<bool> {
        let runtime = {
            let guard = self.servers.lock().await;
            guard
                .get(&requirement.network_id)
                .filter(|server| !server.task.is_finished())
                .map(|server| server.runtime.clone())
        };
        let Some(runtime) = runtime else {
            if require_local_runtime {
                debug!(
                    target: "network",
                    network = %requirement.network_id,
                    service = %requirement.service_name,
                    template = %requirement.template_name,
                    "dependency admission waiting for local discovery runtime"
                );
                return Ok(false);
            }
            return service_dependency_ready_from_replicated_state(
                &self.registry,
                &self.cluster_registry,
                &self.workloads,
                requirement,
            );
        };

        runtime_service_dependency_ready(&runtime, requirement).await
    }

    /// Stop DNS serving and withdraw NodePort mappings for one overlay network.
    pub async fn teardown_network(&self, network_id: Uuid) -> Result<()> {
        let handle = {
            let mut guard = self.servers.lock().await;
            guard.remove(&network_id)
        };

        let listener_result = if let Some(mut handle) = handle {
            // A refresh can already hold a clone of this runtime. Wait for
            // that refresh, then prevent further publication on the old handle.
            *handle.runtime.publication.lock().await = PublicationState::Stopped;
            if let Some(tx) = handle.shutdown.take() {
                let _ = tx.send(true);
            }
            let stopped = handle.task.await.with_context(|| {
                format!("wait for service discovery listener shutdown for network {network_id}")
            });

            if let Err(err) =
                reconcile_managed_host_vip_neighbors(&handle.runtime, HashSet::new()).await
            {
                warn!(
                    target: "network",
                    network = %network_id,
                    "failed to clear host vip neighbours during discovery teardown: {err:#}"
                );
            }
            stopped
        } else {
            Ok(())
        };

        if let Err(err) = self
            .nodeport
            .sync_ports(network_id, &[], &self.services)
            .await
        {
            warn!(
                target: "network",
                network = %network_id,
                "failed to clear nodeport mappings during teardown: {err:#}"
            );
        }
        self.clear_public_endpoint_snapshots(network_id).await;

        listener_result
    }

    /// Remove all derived public endpoint rows owned by one local network runtime.
    async fn clear_public_endpoint_snapshots(&self, network_id: Uuid) {
        let mut guard = self.public_endpoints.lock().await;
        guard.retain(|_, snapshot| snapshot.network_id != network_id);
    }

    /// Stop every active discovery listener and withdraw its local publication state.
    ///
    /// Headless restart tests reuse one process, so discovery needs an explicit
    /// shutdown path that releases resolver sockets and clears NodePort
    /// mappings before a replacement runtime starts from the same persisted
    /// state.
    pub async fn shutdown(&self) -> Result<()> {
        let network_ids = {
            let guard = self.servers.lock().await;
            guard.keys().copied().collect::<Vec<_>>()
        };

        for network_id in network_ids {
            self.teardown_network(network_id).await?;
        }

        Ok(())
    }
}

/// Resolves service backends while one backend-catalog refresh is in progress.
struct ServiceBackendResolver<'a> {
    runtime: &'a DiscoveryRuntime,
    service_assignment_by_task: &'a HashMap<Uuid, (String, String)>,
    health_snapshot: &'a HashMap<Uuid, HealthStatus>,
}

impl ServiceBackendResolver<'_> {
    /// Build every backend list with one pass over this network's attachments.
    ///
    /// One attachment can belong to only one service template. Grouping it here avoids loading
    /// the same attachment and task again for every other template on the network.
    fn resolve_all(&self) -> Result<HashMap<String, ResolvedServiceBackends>> {
        let network_spec = self.runtime.registry.get_spec(self.runtime.network_id)?;
        let expected_family = network_spec
            .as_ref()
            .map(|spec| parse_overlay_cidr(&spec.subnet_cidr))
            .transpose()?
            .map(|subnet| subnet.family);
        let local_only = network_spec
            .as_ref()
            .is_some_and(|spec| spec.driver.is_node_local());
        let local_domain = self
            .runtime
            .registry
            .snat
            .binding(self.runtime.network_id)?;
        let ready_peers: HashSet<Uuid> = self
            .runtime
            .registry
            .list_peer_states(Some(self.runtime.network_id))?
            .into_iter()
            .filter(|state| {
                state.is_ready() && state.snat_domain == local_domain
                    // Network peer-state can arrive before topology metadata during sync. Keep
                    // unknown peers eligible, but fence peers once topology explicitly says Left.
                    && self
                        .runtime
                        .cluster_registry
                        .peer_value_unscoped(state.peer_id)
                        .is_none_or(|peer| peer.is_active())
            })
            .map(|state| state.peer_id)
            .collect();
        let attachments = self
            .runtime
            .registry
            .list_attachments(Some(self.runtime.network_id))
            .context("list attachments for discovery")?;
        let mut cache: HashMap<Uuid, Option<WorkloadValue>> = HashMap::new();
        let mut backends_by_catalog_key: HashMap<String, ResolvedServiceBackends> = HashMap::new();

        tracing::trace!(
            target: "network",
            network = %self.runtime.network_id,
            attachments = attachments.len(),
            "resolving network service backends"
        );

        for attachment in attachments {
            if local_only && attachment.node_id != self.runtime.local_node_id {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    node = %attachment.node_id,
                    local_node = %self.runtime.local_node_id,
                    "skipping remote attachment on node-local bridge network"
                );
                continue;
            }
            if !ready_peers.contains(&attachment.node_id) {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    node = %attachment.node_id,
                    "skipping attachment on node whose network peer state is not ready"
                );
                continue;
            }
            if matches!(
                self.health_snapshot.get(&attachment.node_id),
                Some(HealthStatus::Down)
            ) {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    node = %attachment.node_id,
                    "skipping attachment on down node"
                );
                continue;
            }
            if !attachment.is_ready() {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    state = ?attachment.state,
                    "skipping attachment not ready"
                );
                continue;
            }
            if !attachment.traffic_published {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    "skipping attachment not published for traffic"
                );
                continue;
            }
            let Some(ip_text) = &attachment.assigned_ip else {
                tracing::debug!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    "skipping attachment without ip"
                );
                continue;
            };
            let Some(mac_text) = &attachment.mac else {
                tracing::debug!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    "skipping attachment without mac"
                );
                continue;
            };
            let task_entry = cache
                .entry(attachment.task_id)
                .or_insert_with(|| load_task(&self.runtime.workloads, attachment.task_id));
            let task = match task_entry.as_ref() {
                Some(task) => task,
                None => {
                    tracing::debug!(
                        target: "network",
                        network = %self.runtime.network_id,
                        attachment = %attachment.id,
                        task = %attachment.task_id,
                        "skipping attachment; task record missing"
                    );
                    continue;
                }
            };

            let Some(service_key) = backend_catalog_key_for_attachment(
                &attachment,
                task,
                self.service_assignment_by_task,
            ) else {
                tracing::trace!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    task = %attachment.task_id,
                    "skipping attachment; service and template metadata is missing or inconsistent"
                );
                continue;
            };

            if task.node_id != attachment.node_id {
                if attachment_is_newer_than_task(&attachment, task) {
                    tracing::debug!(
                        target: "network",
                        network = %self.runtime.network_id,
                        attachment = %attachment.id,
                        task = %task.id,
                        expected_node = %task.node_id,
                        actual_node = %attachment.node_id,
                        "keeping attachment; task record appears stale"
                    );
                } else {
                    tracing::debug!(
                        target: "network",
                        network = %self.runtime.network_id,
                        attachment = %attachment.id,
                        task = %task.id,
                        expected_node = %task.node_id,
                        actual_node = %attachment.node_id,
                        "skipping attachment; task moved to another node"
                    );
                    continue;
                }
            }
            if task.state != WorkloadPhase::Running {
                tracing::debug!(
                    target: "network",
                    network = %self.runtime.network_id,
                    attachment = %attachment.id,
                    task = %task.id,
                    state = ?task.state,
                    "skipping attachment; task not running"
                );
                continue;
            }
            let ip_addr = match ip_text.parse::<IpAddr>() {
                Ok(addr) => addr,
                Err(err) => {
                    warn!(
                        target: "network",
                        network = %self.runtime.network_id,
                        task = %attachment.task_id,
                        "invalid attachment ip {}: {err}",
                        ip_text
                    );
                    continue;
                }
            };
            if let Some(expected_family) = expected_family
                && ip_family(ip_addr) != expected_family
            {
                warn!(
                    target: "network",
                    network = %self.runtime.network_id,
                    task = %attachment.task_id,
                    expected_family = ?expected_family,
                    actual_ip = %ip_addr,
                    "attachment ip family does not match overlay subnet"
                );
                continue;
            }
            let mac = match parse_mac(mac_text) {
                Ok(mac) => mac,
                Err(err) => {
                    warn!(
                        target: "network",
                        network = %self.runtime.network_id,
                        task = %attachment.task_id,
                        "invalid attachment mac {}: {err}",
                        mac_text
                    );
                    continue;
                }
            };
            let backend = BackendAddress { ip: ip_addr, mac };
            let service_backends = backends_by_catalog_key.entry(service_key).or_default();
            if attachment.node_id == self.runtime.local_node_id {
                service_backends.local_candidates.push(backend.clone());
            }
            service_backends.candidates.push(backend);
        }

        tracing::trace!(
            target: "network",
            network = %self.runtime.network_id,
            service_templates = backends_by_catalog_key.len(),
            backends = backends_by_catalog_key
                .values()
                .map(|entry| entry.candidates.len())
                .sum::<usize>(),
            "resolved network service backends"
        );

        Ok(backends_by_catalog_key)
    }
}

/// Service and template names used to decide which backend list receives an attachment.
#[derive(Clone, Copy)]
struct ServiceTemplateNames<'a> {
    service_name: &'a str,
    template_name: &'a str,
}

/// Return whether two records name the same service template, ignoring DNS casing.
fn same_service_template(left: ServiceTemplateNames<'_>, right: ServiceTemplateNames<'_>) -> bool {
    let same_service = left.service_name.eq_ignore_ascii_case(right.service_name);
    let same_template = left.template_name.eq_ignore_ascii_case(right.template_name);
    same_service && same_template
}

/// Decide which service template should receive this attachment as a backend.
///
/// The service and template can be recorded in the attachment, the task owner, and the service's
/// assigned task list. Some records may be missing while updates replicate, but records that are
/// present must name the same service and template. A disagreement returns `None` so discovery
/// cannot route traffic to the wrong service.
fn backend_catalog_key_for_attachment(
    attachment: &NetworkAttachmentValue,
    task: &WorkloadValue,
    service_assignment_by_task: &HashMap<Uuid, (String, String)>,
) -> Option<String> {
    let names_from_attachment = match (
        attachment.service_name.as_deref(),
        attachment.template_name.as_deref(),
    ) {
        (Some(service_name), Some(template_name)) => Some(ServiceTemplateNames {
            service_name,
            template_name,
        }),
        _ => None,
    };
    let names_from_task_owner = task.service_owner().map(|owner| ServiceTemplateNames {
        service_name: owner.service_name.as_str(),
        template_name: owner.template.as_str(),
    });
    let names_from_service_assignment =
        service_assignment_by_task
            .get(&attachment.task_id)
            .map(|(service_name, template_name)| ServiceTemplateNames {
                service_name: service_name.as_str(),
                template_name: template_name.as_str(),
            });
    let mut recorded_names = [
        names_from_attachment,
        names_from_task_owner,
        names_from_service_assignment,
    ]
    .into_iter()
    .flatten();
    let first_recorded_names = recorded_names.next()?;

    for other_recorded_names in recorded_names {
        if !same_service_template(first_recorded_names, other_recorded_names) {
            return None;
        }
    }

    Some(discovery_service_key(
        first_recorded_names.service_name,
        first_recorded_names.template_name,
    ))
}

/// Build the canonical DNS catalog key for one service template.
fn discovery_service_key(service_name: &str, template_name: &str) -> String {
    format!(
        "{}.{}",
        template_name.to_ascii_lowercase(),
        service_name.to_ascii_lowercase()
    )
}

/// Load the most relevant task value so discovery follows the current scheduling decision.
fn load_task(workloads: &WorkloadStore, id: Uuid) -> Option<WorkloadValue> {
    let key = UuidKey::from(id);
    let snapshot = workloads.get_snapshot(&key).ok()??;
    select_best_workload_value(snapshot.as_slice())
}

/// Evaluate dependency readiness from replicated control-plane state when no DNS runtime exists.
///
/// Non-privileged tests and unsupported platforms cannot bind the per-network resolver address, but
/// they can still validate the ordering contract that target admission relies on: the dependency task
/// is running, its attachment is ready and traffic-published, and the attachment node's network peer
/// row is ready. Kernel-backed nodes use the real discovery catalog instead.
fn service_dependency_ready_from_replicated_state(
    registry: &NetworkRegistry,
    cluster_registry: &Registry,
    workloads: &WorkloadStore,
    requirement: &NetworkServiceDependencyRequirement,
) -> Result<bool> {
    let ready_peers = registry
        .list_peer_states(Some(requirement.network_id))?
        .into_iter()
        .filter(|state| {
            state.is_ready()
                // This fallback runs without a local DNS runtime. Match the catalog path: unknown
                // topology metadata is tolerated, explicit non-membership is not.
                && cluster_registry
                    .peer_value_unscoped(state.peer_id)
                    .is_none_or(|peer| peer.is_active())
        })
        .map(|state| state.peer_id)
        .collect::<HashSet<_>>();
    let attachments = registry
        .list_attachments(Some(requirement.network_id))
        .context("list attachments for dependency admission fallback")?;

    for attachment in attachments {
        if !ready_peers.contains(&attachment.node_id)
            || !attachment.is_ready()
            || !attachment.traffic_published
        {
            continue;
        }

        let Some(task) = load_task(workloads, attachment.task_id) else {
            continue;
        };
        if task.node_id != attachment.node_id
            || task.state != WorkloadPhase::Running
            || !task.service_owner().is_some_and(|owner| {
                owner
                    .service_name
                    .eq_ignore_ascii_case(&requirement.service_name)
                    && owner
                        .template
                        .eq_ignore_ascii_case(&requirement.template_name)
            })
        {
            continue;
        }

        return Ok(true);
    }

    Ok(false)
}

/// Decide whether an attachment should be trusted over a stale task record during convergence.
fn attachment_is_newer_than_task(
    attachment: &crate::network::types::NetworkAttachmentValue,
    task: &WorkloadValue,
) -> bool {
    let attachment_ts = attachment_revision_timestamp(attachment);
    let task_ts = task_revision_timestamp(task);

    match (attachment_ts, task_ts) {
        (Some(attachment_ts), Some(task_ts)) => attachment_ts >= task_ts,
        (Some(_), None) => true,
        (None, Some(_)) => false,
        (None, None) => false,
    }
}

/// Extract a comparable revision timestamp from an attachment to resolve reschedule races.
fn attachment_revision_timestamp(
    attachment: &crate::network::types::NetworkAttachmentValue,
) -> Option<chrono::DateTime<chrono::Utc>> {
    parse_rfc3339(attachment.task_updated_at.as_deref())
        .or_else(|| parse_rfc3339(Some(&attachment.updated_at)))
        .or_else(|| parse_rfc3339(Some(&attachment.created_at)))
}

/// Extract a comparable revision timestamp from a task to detect stale task records.
fn task_revision_timestamp(task: &WorkloadValue) -> Option<chrono::DateTime<chrono::Utc>> {
    parse_rfc3339(Some(&task.updated_at)).or_else(|| parse_rfc3339(Some(&task.created_at)))
}

/// Parse RFC3339 timestamps from optional string inputs for revision comparisons.
fn parse_rfc3339(raw: Option<&str>) -> Option<chrono::DateTime<chrono::Utc>> {
    let raw = raw?;
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .ok()
}

/// Sort backend endpoints deterministically so LB programming is stable across refreshes.
fn sort_backends(backends: &mut [BackendAddress]) {
    backends.sort_by(|a, b| compare_ip_addrs(a.ip, b.ip).then_with(|| a.mac.cmp(&b.mac)));
}

/// Return the overlay family associated with a concrete attachment or resolver address.
fn ip_family(ip: IpAddr) -> OverlayIpFamily {
    match ip {
        IpAddr::V4(_) => OverlayIpFamily::Ipv4,
        IpAddr::V6(_) => OverlayIpFamily::Ipv6,
    }
}

/// Keep backend ordering stable across nodes by comparing family first and octets second.
fn compare_ip_addrs(left: IpAddr, right: IpAddr) -> std::cmp::Ordering {
    match (left, right) {
        (IpAddr::V4(left), IpAddr::V4(right)) => left.octets().cmp(&right.octets()),
        (IpAddr::V6(left), IpAddr::V6(right)) => left.octets().cmp(&right.octets()),
        (IpAddr::V4(_), IpAddr::V6(_)) => std::cmp::Ordering::Less,
        (IpAddr::V6(_), IpAddr::V4(_)) => std::cmp::Ordering::Greater,
    }
}

/// Map every assigned task ID to the service template that created it.
fn build_service_assignment_by_task(specs: &[ServiceSpecValue]) -> HashMap<Uuid, (String, String)> {
    let mut assignments = HashMap::new();
    for spec in specs {
        let replica_ids = spec.assigned_replica_ids();
        let mut ids = replica_ids.iter();
        for template in &spec.task_templates {
            for _ in 0..template.replicas {
                let Some(task_id) = ids.next() else { break };
                assignments.insert(*task_id, (spec.service_name.clone(), template.name.clone()));
            }
        }
    }
    assignments
}

/// Builds ingress-pool publication state once per distinct pool referenced by this network.
fn build_ingress_pool_publication_states(
    runtime: &DiscoveryRuntime,
    service_specs: &[ServiceSpecValue],
    health_snapshot: &HashMap<Uuid, HealthStatus>,
) -> Result<HashMap<String, IngressPoolPublicationState>> {
    let pool_names = referenced_ingress_pool_names(service_specs, runtime.network_id);
    if pool_names.is_empty() {
        return Ok(HashMap::new());
    }

    let mut states = HashMap::with_capacity(pool_names.len());
    let mut resolved_pools = Vec::new();
    for pool_name in pool_names {
        match runtime
            .ingress_pools
            .get_by_name(&pool_name)
            .with_context(|| format!("load ingress pool '{pool_name}'"))?
        {
            Some(pool) => resolved_pools.push((pool_name, pool)),
            None => {
                states.insert(
                    pool_name.clone(),
                    IngressPoolPublicationState {
                        selected_local: false,
                        ready: false,
                        detail: Some(format!("ingress pool '{pool_name}' is not defined")),
                    },
                );
            }
        }
    }

    if resolved_pools.is_empty() {
        return Ok(states);
    }

    let candidates = ingress_pool_candidate_nodes(runtime, health_snapshot)?;
    for (pool_name, pool) in resolved_pools {
        states.insert(
            pool_name,
            select_ingress_pool_publication_state(runtime, &pool, &candidates),
        );
    }

    Ok(states)
}

/// Returns normalized ingress-pool names referenced by templates attached to one network.
fn referenced_ingress_pool_names(
    service_specs: &[ServiceSpecValue],
    network_id: Uuid,
) -> HashSet<String> {
    let mut pool_names = HashSet::new();
    for spec in service_specs {
        for template in &spec.task_templates {
            if !template
                .networks
                .iter()
                .any(|net| net.network_id == network_id)
            {
                continue;
            }
            if let PublicIngressPolicy::IngressPool { pool } = &template.public_ingress {
                let pool_name = pool.trim();
                if !pool_name.is_empty() {
                    pool_names.insert(pool_name.to_string());
                }
            }
        }
    }
    pool_names
}

/// Looks up precomputed ingress-pool state for one service publication policy.
fn ingress_pool_publication_state(
    policy: &PublicIngressPolicy,
    states: &HashMap<String, IngressPoolPublicationState>,
) -> Option<IngressPoolPublicationState> {
    let PublicIngressPolicy::IngressPool { pool } = policy else {
        return None;
    };
    let pool_name = pool.trim();
    if pool_name.is_empty() {
        return Some(IngressPoolPublicationState {
            selected_local: false,
            ready: false,
            detail: Some("ingress pool name is empty".to_string()),
        });
    }

    states.get(pool_name).cloned().or_else(|| {
        Some(IngressPoolPublicationState {
            selected_local: false,
            ready: false,
            detail: Some(format!("ingress pool '{pool_name}' is not defined")),
        })
    })
}

/// Selects this node's publication state for one resolved ingress pool.
fn select_ingress_pool_publication_state(
    runtime: &DiscoveryRuntime,
    pool_spec: &IngressPoolSpecValue,
    candidates: &[PlacementNode],
) -> IngressPoolPublicationState {
    let selection = runtime.ingress_pools.select_nodes(pool_spec, candidates);
    let selected_local = selection
        .selected_nodes
        .iter()
        .any(|node| node.node_id == runtime.local_node_id);
    let ready = selection.is_ready();
    let detail = (!ready).then(|| {
        format!(
            "ingress pool '{}' selected {}/{} required nodes from {} eligible candidates",
            selection.pool_name,
            selection.selected_nodes.len(),
            selection.min_nodes,
            selection.eligible_count
        )
    });

    IngressPoolPublicationState {
        selected_local,
        ready,
        detail,
    }
}

/// Builds scheduler-visible ingress pool candidates from converged peer metadata.
fn ingress_pool_candidate_nodes(
    runtime: &DiscoveryRuntime,
    health_snapshot: &HashMap<Uuid, HealthStatus>,
) -> Result<Vec<PlacementNode>> {
    let peers = runtime
        .cluster_registry
        .peer_values_snapshot()
        .context("load peer metadata for ingress pool selection")?;
    let mut candidates = Vec::with_capacity(peers.len());
    for (node_id, value) in peers {
        if !value.scheduling.schedulable || !value.readiness.is_ready() {
            continue;
        }
        if matches!(health_snapshot.get(&node_id), Some(HealthStatus::Down)) {
            continue;
        }
        candidates.push(PlacementNode::new(
            node_id,
            value.hostname,
            value.address,
            value.platform_os,
            value.platform_arch,
            value.labels.labels,
        ));
    }
    Ok(candidates)
}

/// Parse a persisted attachment MAC string into the fixed byte array expected by dataplane maps.
fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.split(':').collect();
    if parts.len() != 6 {
        return Err("wrong number of octets".to_string());
    }
    let mut mac = [0u8; 6];
    for (idx, part) in parts.iter().enumerate() {
        mac[idx] = u8::from_str_radix(part, 16).map_err(|err| err.to_string())?;
    }
    Ok(mac)
}

#[derive(Default)]
struct ServiceLoadBalancer {
    cursors: HashMap<(Uuid, String), usize>,
}

impl ServiceLoadBalancer {
    /// Track one per-service cursor offset so successive DNS responses rotate their primary backend.
    ///
    /// Normal service DNS should prefer the stable service VIP whenever dataplane programming
    /// succeeds. This cursor remains as the backend-only fallback path for environments where VIP
    /// programming is unavailable and Mantissa still has to expose attachment addresses directly.
    fn next_offset(
        &mut self,
        network_id: Uuid,
        discovery_name: &str,
        backend_count: usize,
    ) -> usize {
        if backend_count == 0 {
            return 0;
        }
        let key = (network_id, discovery_name.to_ascii_lowercase());
        let cursor = self.cursors.entry(key).or_insert(0);
        let offset = *cursor % backend_count;
        *cursor = cursor.wrapping_add(1);
        offset
    }
}

/// Rotate the ordered list of backend addresses so the requested offset becomes the first entry.
fn rotate_addresses(mut addresses: Vec<IpAddr>, offset: usize) -> Vec<IpAddr> {
    if addresses.is_empty() {
        return addresses;
    }
    let shift = offset % addresses.len();
    addresses.rotate_left(shift);
    addresses
}

/// Rebuild the derived backend catalog when source stores or peer health have changed.
async fn refresh_backend_catalog_if_needed(
    runtime: &DiscoveryRuntime,
    health_snapshot: &HashMap<Uuid, HealthStatus>,
) -> Result<()> {
    let attachment_generation = runtime.registry.attachment_change_clock();
    let workload_generation = runtime.workloads.change_clock();
    let service_generation = runtime.services.change_clock();
    let peer_generation = runtime.registry.peer_change_clock();
    let cluster_peer_generation = runtime.cluster_registry.peer_store_change_clock();
    let ingress_pool_generation = runtime.ingress_pools.change_clock();
    let health_fingerprint = health_snapshot_fingerprint(health_snapshot);

    let previous_services = {
        let guard = runtime.backend_catalog.lock().await;
        if guard.attachment_generation == attachment_generation
            && guard.workload_generation == workload_generation
            && guard.service_generation == service_generation
            && guard.peer_generation == peer_generation
            && guard.cluster_peer_generation == cluster_peer_generation
            && guard.ingress_pool_generation == ingress_pool_generation
            && guard.health_fingerprint == health_fingerprint
        {
            return Ok(());
        }
        guard.services.clone()
    };

    let service_specs = runtime
        .services
        .list()
        .context("load service specs for backend catalog refresh")?;
    let ingress_pool_states =
        build_ingress_pool_publication_states(runtime, &service_specs, health_snapshot)?;
    let service_assignment_by_task = build_service_assignment_by_task(&service_specs);
    let mut next_services = HashMap::new();
    for spec in &service_specs {
        if matches!(
            spec.status(),
            ServiceStatus::Stopping | ServiceStatus::Stopped
        ) {
            continue;
        }

        for template in &spec.task_templates {
            if !template
                .networks
                .iter()
                .any(|net| net.network_id == runtime.network_id)
            {
                continue;
            }

            let service_name = spec.service_name.clone();
            let template_name = template.name.clone();
            let discovery_name = discovery_service_key(&service_name, &template_name);
            let public_port = template.public_port();
            let public_target_port = template.public_target_port();
            let public_protocols = if public_port.is_some() {
                template.public_protocols().map(nodeport_protocol).collect()
            } else {
                Vec::new()
            };
            let public_ingress = template.public_ingress();
            let ingress_pool_publication =
                ingress_pool_publication_state(&public_ingress, &ingress_pool_states);
            let service_key = discovery_name.clone();

            next_services.insert(
                service_key,
                ServiceBackendCatalogEntry {
                    service_id: spec.id,
                    service_epoch: spec.service_epoch,
                    manifest_id: spec.manifest_id,
                    public_source_cidrs: Arc::from(template.public_source_cidrs.as_slice()),
                    template_name,
                    discovery_name,
                    candidates: Vec::new(),
                    local_candidates: Vec::new(),
                    readiness: template.readiness().cloned(),
                    expose_to_host: public_port.is_some(),
                    public_port,
                    public_ingress,
                    ingress_pool_publication,
                    public_target_port,
                    public_protocols,
                },
            );
        }
    }

    if !next_services.is_empty() {
        let resolver = ServiceBackendResolver {
            runtime,
            service_assignment_by_task: &service_assignment_by_task,
            health_snapshot,
        };
        for (service_key, resolved) in resolver.resolve_all()? {
            let Some(service) = next_services.get_mut(&service_key) else {
                continue;
            };
            service.candidates = resolved.candidates;
            service.local_candidates = resolved.local_candidates;
        }
    }

    {
        let mut guard = runtime.health.lock().await;
        let mut service_keys: HashSet<String> =
            previous_services.keys().cloned().collect::<HashSet<_>>();
        service_keys.extend(next_services.keys().cloned());
        for service_key in service_keys {
            reconcile_service_health_cache(
                &mut guard,
                runtime.network_id,
                &service_key,
                previous_services.get(&service_key),
                next_services.get(&service_key),
            );
        }
    }

    let mut guard = runtime.backend_catalog.lock().await;
    guard.attachment_generation = attachment_generation;
    guard.workload_generation = workload_generation;
    guard.service_generation = service_generation;
    guard.peer_generation = peer_generation;
    guard.cluster_peer_generation = cluster_peer_generation;
    guard.ingress_pool_generation = ingress_pool_generation;
    guard.health_fingerprint = health_fingerprint;
    guard.services = next_services;
    Ok(())
}

/// Hash a peer-health snapshot into a stable fingerprint so backend cache invalidation can react
/// to node liveness changes that affect candidate filtering.
fn health_snapshot_fingerprint(snapshot: &HashMap<Uuid, HealthStatus>) -> u64 {
    let mut entries: Vec<(Uuid, HealthStatus)> = snapshot.iter().map(|(k, v)| (*k, *v)).collect();
    entries.sort_by_key(|(peer, _)| *peer);
    let mut hasher = Hasher::new();
    for (peer_id, status) in entries {
        hasher.update(peer_id.as_bytes());
        hasher.update(&[health_status_discriminant(status)]);
    }
    let digest = hasher.finalize();
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&digest.as_bytes()[..8]);
    u64::from_le_bytes(bytes)
}

/// Encode health status as a compact numeric discriminant for cache fingerprinting.
fn health_status_discriminant(status: HealthStatus) -> u8 {
    match status {
        HealthStatus::Unknown => 0,
        HealthStatus::Alive => 1,
        HealthStatus::Suspect => 2,
        HealthStatus::Down => 3,
        HealthStatus::Degraded => 4,
    }
}

/// Periodically refresh health and BPF state for all services attached to a specific network so
/// dataplane programming keeps up with container restarts even when no DNS queries arrive.
async fn refresh_network_services(runtime: &DiscoveryRuntime) -> Result<()> {
    let mut publication = runtime.publication.lock().await;
    let PublicationState::Active {
        last_nodeport_error,
    } = &mut *publication
    else {
        return Ok(());
    };

    let Err(error) = publish_network_services(runtime, last_nodeport_error).await else {
        return Ok(());
    };

    let revoked = runtime
        .nodeport
        .revoke_unconfirmed_source_rules(runtime.network_id, &runtime.services)
        .await;
    if revoked.is_empty() {
        return Err(error);
    }

    let mut snapshots = runtime.public_endpoints.lock().await;
    for snapshot in snapshots
        .values_mut()
        .filter(|row| row.network_id == runtime.network_id)
    {
        let selector = NodePortSelector::new(snapshot.key.public_port, snapshot.key.protocol);
        if revoked.contains(&selector) {
            snapshot.ready = false;
            snapshot.applied_source_policy = None;
            snapshot.detail = Some(format!(
                "NodePort source rule withdrawn after discovery failed: {error:#}"
            ));
        }
    }

    Err(error)
}

/// Publish healthy backends and their public sockets while the network's refresh lock is held.
async fn publish_network_services(
    runtime: &DiscoveryRuntime,
    last_nodeport_error: &mut Option<String>,
) -> Result<()> {
    let health_snapshot = runtime.health_monitor.snapshot();
    refresh_backend_catalog_if_needed(runtime, &health_snapshot).await?;
    let entries: Vec<ServiceBackendCatalogEntry> = {
        let guard = runtime.backend_catalog.lock().await;
        guard.services.values().cloned().collect()
    };
    let mut nodeport_entries = Vec::with_capacity(entries.len().saturating_mul(2));
    let mut public_endpoint_observations = Vec::with_capacity(entries.len());
    let mut host_vips = HashSet::with_capacity(entries.len());

    // Keep an address in use through publication, even if a migration starts
    // between programming a VIP and publishing the public port that uses it.
    let writers = runtime
        .registry
        .address_exclusions()
        .writers(runtime.network_id);
    let _writer = writers.allocations.read().await;

    let spec = runtime
        .registry
        .get_spec(runtime.network_id)?
        .context("network disappeared during service discovery")?;
    let effective = runtime.registry.address_exclusions().effective_spec(&spec);
    let assignments = if spec.driver.supports_service_vip() {
        let names = entries.iter().map(|entry| entry.discovery_name.clone());
        let assignments = runtime
            .registry
            .addresses
            .assign_services(&effective, names)
            .await?;

        // Pinned maps survive a daemon restart. Withdraw old addresses before publishing new
        // tables so a cached answer for a disputed VIP cannot select either service.
        if let Some(lb) = &runtime.bpf_lb {
            let assigned: HashSet<_> = assignments.values().map(|vip| vip.address).collect();
            for vip in lb.programmed_vips(runtime.network_id)? {
                if !assigned.contains(&vip) {
                    lb.withdraw_vip(runtime.network_id, vip)?;
                    runtime.host_vip_neighbors.lock().await.insert(vip);
                }
            }
        }
        assignments
    } else {
        HashMap::new()
    };

    let mut published_vips = HashSet::with_capacity(assignments.len());
    for entry in entries {
        let vip = assignments.get(&entry.discovery_name).copied();
        let result =
            refresh_single_service(runtime, &entry, spec.driver, vip, &mut published_vips).await;
        nodeport_entries.extend(result.nodeport_mappings);
        if let Some(observation) = result.public_endpoint {
            public_endpoint_observations.push(observation);
        }
        if let Some(vip) = result.host_vip {
            host_vips.insert(vip);
        }
    }

    *runtime.published_vips.write() = published_vips;

    let publications = runtime
        .nodeport
        .sync_ports(runtime.network_id, &nodeport_entries, &runtime.services)
        .await
        .map_err(|error| format!("{error:#}"));

    match &publications {
        Err(error) if last_nodeport_error.as_ref() != Some(error) => {
            warn!(
                target: "network",
                network = %runtime.network_id,
                "failed to sync public nodeport mappings: {error}"
            );
            *last_nodeport_error = Some(error.clone());
        }
        Ok(_) => *last_nodeport_error = None,
        Err(_) => {}
    }

    let mut snapshots = Vec::new();
    for observation in &public_endpoint_observations {
        for protocol in observation.protocols.iter().copied() {
            if let Some(snapshot) =
                public_endpoint_snapshot_for_protocol(observation, protocol, &publications)
            {
                snapshots.push(snapshot);
            }
        }
    }

    let detail_result = apply_public_endpoint_observations(&runtime.services, &snapshots).await;
    replace_public_endpoint_snapshots(runtime, snapshots).await;

    if let Err(err) = reconcile_managed_host_vip_neighbors(runtime, host_vips).await {
        warn!(
            target: "network",
            network = %runtime.network_id,
            "failed to reconcile host vip neighbours: {err:#}"
        );
    }
    detail_result
}

/// Refresh one discovery runtime and check whether a dependency has selected backends.
async fn runtime_service_dependency_ready(
    runtime: &DiscoveryRuntime,
    requirement: &NetworkServiceDependencyRequirement,
) -> Result<bool> {
    refresh_network_services(runtime).await?;
    let catalog_key = discovery_service_key(&requirement.service_name, &requirement.template_name);
    let entry = {
        let guard = runtime.backend_catalog.lock().await;
        guard.services.get(&catalog_key).cloned()
    };
    let Some(entry) = entry else {
        return Ok(false);
    };

    let backends = if entry.readiness.is_some() {
        let guard = runtime.health.lock().await;
        filter_cached_backends(
            &guard,
            requirement.network_id,
            &entry.discovery_name,
            entry.candidates.clone(),
        )
    } else {
        entry.candidates.clone()
    };
    let selected = normalize_backend_selection(
        requirement.network_id,
        &entry.discovery_name,
        entry.candidates,
        backends,
        entry.readiness.is_some(),
        "dependency-admission",
    );
    Ok(!selected.is_empty())
}

/// Reconcile the host VIP neighbours owned by this local discovery runtime.
async fn reconcile_managed_host_vip_neighbors(
    runtime: &DiscoveryRuntime,
    desired_vips: HashSet<IpAddr>,
) -> Result<()> {
    if runtime.bpf_lb.is_none() {
        return Ok(());
    }

    let managed_vips = {
        let guard = runtime.host_vip_neighbors.lock().await;
        guard
            .union(&desired_vips)
            .copied()
            .collect::<HashSet<IpAddr>>()
    };

    reconcile_host_vip_neighbors(runtime.network_id, &desired_vips, &managed_vips).await?;

    let mut guard = runtime.host_vip_neighbors.lock().await;
    *guard = desired_vips;
    Ok(())
}

/// Refresh healthy backend list and VIP programming for a single service so clients connected via
/// the VIP can fail over even if they do not issue new DNS lookups.
///
/// Returns nodeport mappings when the service is marked public so external listeners can be
/// reconciled by the caller.
async fn refresh_single_service(
    runtime: &DiscoveryRuntime,
    service: &ServiceBackendCatalogEntry,
    driver: NetworkDriver,
    assignment: Option<ServiceVip>,
    published_vips: &mut HashSet<IpAddr>,
) -> ServiceRefreshResult {
    let service_name = service.discovery_name.as_str();
    let candidates = service.candidates.clone();
    let mut backends = evaluate_backend_health(
        &runtime.health,
        &runtime.registry,
        runtime.network_id,
        service_name,
        candidates.clone(),
        service.readiness.clone(),
    )
    .await;

    backends = normalize_backend_selection(
        runtime.network_id,
        service_name,
        candidates,
        backends,
        service.readiness.is_some(),
        "refresh",
    );

    if !driver.supports_service_vip() {
        return ServiceRefreshResult {
            nodeport_mappings: Vec::new(),
            public_endpoint: service.public_port.and_then(|port| {
                public_endpoint_observation(
                    runtime,
                    service,
                    false,
                    Some(format!(
                        "template '{}' public port {} requires a vxlan network; bridge networks only publish node-local DNS backends",
                        service.template_name, port
                    )),
                )
            }),
            host_vip: None,
        };
    }

    if backends.is_empty() {
        let _ = sync_service_vip_for_backends(runtime, service_name, assignment, &[], false).await;
        return ServiceRefreshResult {
            nodeport_mappings: Vec::new(),
            public_endpoint: service.public_port.and_then(|port| {
                public_endpoint_observation(
                    runtime,
                    service,
                    false,
                    Some(format!(
                        "template '{}' public port {} has no healthy backends",
                        service.template_name, port
                    )),
                )
            }),
            // Only keep the host VIP neighbour alive while at least one backend is published.
            host_vip: None,
        };
    }

    let publish_nodeport = should_publish_nodeport(service, &backends);
    let published = sync_service_vip_for_backends(
        runtime,
        service_name,
        assignment,
        &backends,
        service.expose_to_host && publish_nodeport,
    )
    .await;
    if let Some((vip, true)) = published {
        published_vips.insert(vip);
    }

    if let Some((vip, programmed)) = published
        && let Some(port) = service.public_port
    {
        let vip_port = service.public_target_port.unwrap_or(port);
        if !publish_nodeport {
            let public_endpoint = public_ingress_suppression_detail(service).and_then(|detail| {
                public_endpoint_observation(runtime, service, false, Some(detail))
            });
            return ServiceRefreshResult {
                nodeport_mappings: Vec::new(),
                public_endpoint,
                host_vip: None,
            };
        }

        if !programmed {
            return ServiceRefreshResult {
                nodeport_mappings: Vec::new(),
                public_endpoint: public_endpoint_observation(
                    runtime,
                    service,
                    false,
                    Some(format!(
                        "template '{}' public port {} lost VIP programming; internal discovery is still available",
                        service.template_name, port
                    )),
                ),
                host_vip: (service.expose_to_host && publish_nodeport).then_some(vip),
            };
        }

        let manifest = NodePortManifest {
            service_id: service.service_id,
            id: service.manifest_id,
            generation: service.service_epoch,
            source_cidrs: service.public_source_cidrs.clone(),
        };
        let mut mappings = Vec::with_capacity(service.public_protocols.len());
        for protocol in service.public_protocols.iter().copied() {
            mappings.push(NodePortMapping {
                port,
                vip,
                vip_port,
                protocol,
                manifest: manifest.clone(),
            });
        }
        return ServiceRefreshResult {
            nodeport_mappings: mappings,
            public_endpoint: public_endpoint_observation(runtime, service, true, None),
            host_vip: service.expose_to_host.then_some(vip),
        };
    }

    ServiceRefreshResult {
        nodeport_mappings: Vec::new(),
        public_endpoint: service.public_port.and_then(|port| {
            public_endpoint_observation(
                runtime,
                service,
                false,
                Some(format!(
                    "template '{}' public port {} has no usable service VIP on this overlay",
                    service.template_name, port
                )),
            )
        }),
        host_vip: None,
    }
}

/// Decide whether this node should publish the public NodePort for a service template.
fn should_publish_nodeport(
    service: &ServiceBackendCatalogEntry,
    selected_backends: &[BackendAddress],
) -> bool {
    if service.public_port.is_none() {
        return false;
    }
    match &service.public_ingress {
        PublicIngressPolicy::AllNodes => true,
        PublicIngressPolicy::TaskNodes => {
            selected_backends_include_local(selected_backends, &service.local_candidates)
        }
        PublicIngressPolicy::IngressPool { .. } => service
            .ingress_pool_publication
            .as_ref()
            .is_some_and(|state| state.ready && state.selected_local),
    }
}

/// Returns the public-endpoint detail for publication policies that are blocked locally.
fn public_ingress_suppression_detail(service: &ServiceBackendCatalogEntry) -> Option<String> {
    let PublicIngressPolicy::IngressPool { pool } = &service.public_ingress else {
        return None;
    };
    let state = service.ingress_pool_publication.as_ref()?;
    if state.ready {
        return None;
    }
    Some(
        state
            .detail
            .clone()
            .unwrap_or_else(|| format!("ingress pool '{pool}' is not ready")),
    )
}

/// Returns true when at least one selected healthy backend belongs to the local node.
fn selected_backends_include_local(
    selected_backends: &[BackendAddress],
    local_candidates: &[BackendAddress],
) -> bool {
    if local_candidates.is_empty() {
        return false;
    }
    let local_identities: HashSet<(IpAddr, [u8; 6])> =
        local_candidates.iter().map(backend_identity).collect();
    selected_backends
        .iter()
        .map(backend_identity)
        .any(|identity| local_identities.contains(&identity))
}

/// Reduces a backend to the stable identity used by dataplane maps.
fn backend_identity(backend: &BackendAddress) -> (IpAddr, [u8; 6]) {
    (backend.ip, backend.mac)
}

#[cfg(test)]
mod tests;
