use crate::cluster::ClusterViewId;
use crate::config;
use crate::gossip::Message;
use crate::ingress::registry::IngressPoolRegistry;
use crate::ingress::types::{IngressPoolSpecValue, select_ingress_pool_nodes};
#[cfg(target_os = "linux")]
use crate::network::VXLAN_PORT;
use crate::network::allocator::parse_overlay_cidr;
use crate::network::attachment::{PlatformAttachmentProvisioner, host_iface_name};
#[cfg(target_os = "linux")]
use crate::network::bpf::overlay_bpf_program_specs;
use crate::network::bpf::{NetworkBpfManager, NetworkInterfaceContext};
use crate::network::defaults::merge_default_bpf_programs;
use crate::network::discovery::{PublicEndpointSnapshot, ServiceDiscovery, ServiceDiscoveryInit};
use crate::network::events::ForwardingEvent;
use crate::network::map_capacity::MapCapacityPlan;
use crate::network::naming::managed_interface_suffix;
#[cfg(target_os = "linux")]
use crate::network::naming::{collect_orphaned_network_suffixes, is_managed_overlay_link_name};
use crate::network::nodeport::NodePortManager;
use crate::network::registry::NetworkRegistry;
#[cfg(target_os = "linux")]
use crate::network::snat::SnatAssignment;
#[cfg(target_os = "linux")]
use crate::network::snat::activation::{AddressWait, PublisherAddresses, Selection};
use crate::network::types::{
    BpfProgramSpec, NetworkAttachmentState, NetworkDriver, NetworkEvent,
    NetworkLocalRealizationState, NetworkPeerState, NetworkPeerStateValue,
    NetworkServiceDependencyRequirement, NetworkSpecValue, NetworkStatus,
};
use crate::network::wireguard::{self, WireGuardUnderlayState};
use crate::registry::Registry;
use crate::scheduler::placement::PlacementNode;
use crate::services::registry::ServiceRegistry;
use crate::services::types::{PublicIngressPolicy, ServiceSpecValue, ServiceStatus};
use crate::store::replicated::workloads::WorkloadStore;
use crate::topology::peers::PeerValue;
use anyhow::{Context, Result, anyhow};
use async_channel::Sender;
#[cfg(target_os = "linux")]
use aya::{programs::ProgramError, sys::SyscallError};
use mantissa_client::networks::SnatReservationChange;
use mantissa_health::Status as HealthStatus;
use std::collections::{HashMap, HashSet};
use std::future;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use tokio::sync::{Mutex as AsyncMutex, Notify, mpsc::UnboundedReceiver};
use tokio::time::{Duration, sleep};
use tracing::{debug, info, warn};
use uuid::Uuid;

/// Default periodic reconciliation interval for drift detection when no events are pending.
const DEFAULT_RECONCILE_DRIFT_INTERVAL: Duration = Duration::from_secs(60);
/// Default frequency to check for attachment updates that require forwarding refresh.
const DEFAULT_ATTACHMENT_REFRESH_INTERVAL: Duration = Duration::from_secs(5);
/// Retry interval for service-discovery startup after local interface programming.
const DISCOVERY_RETRY_INTERVAL: Duration = Duration::from_millis(100);
/// Number of short retries before discovery startup falls back to the normal drift sweep.
const DISCOVERY_RETRY_ATTEMPTS: usize = 10;
/// Default overlay MTU used when a network spec omits an explicit MTU.
pub(crate) const DEFAULT_MTU: u32 = 1450;
/// Default MTU for node-local bridge networks when the operator omits an explicit value.
pub(crate) const DEFAULT_BRIDGE_MTU: u32 = 1500;
/// Minimum interval between expensive WireGuard interface reconciles.
const WIREGUARD_RECONCILE_DEBOUNCE: Duration = Duration::from_secs(1);
/// Number of short retries scheduled after WireGuard reconciliation is debounce-skipped.
const WIREGUARD_RECONCILE_RETRY_LIMIT: usize = 3;
/// Error prefix used for the expected encrypted-underlay convergence gate.
const WIREGUARD_UNDERLAY_NOT_READY_ERROR_PREFIX: &str = "wireguard underlay not ready";
/// Number of checks used when waiting for netlink link state to converge.
#[cfg(target_os = "linux")]
const LINK_STATE_SETTLE_ATTEMPTS: usize = 10;
/// Delay between netlink link-state convergence checks.
#[cfg(target_os = "linux")]
const LINK_STATE_SETTLE_DELAY: Duration = Duration::from_millis(20);
/// Number of netlink update retries after a transient link-state failure.
#[cfg(target_os = "linux")]
const LINK_STATE_UPDATE_RETRIES: usize = 2;
/// Maximum time one local-use admission may wait for on-demand realization to converge.
const LOCAL_REALIZATION_ADMISSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Short delay between local-use realization retries while admission is waiting.
const LOCAL_REALIZATION_RETRY_INTERVAL: Duration = Duration::from_millis(250);

#[derive(Clone)]
pub struct NetworkController {
    inner: Arc<NetworkControllerInner>,
}

struct NetworkControllerInner {
    registry: NetworkRegistry,
    node_id: Uuid,
    node_name: String,
    cluster_registry: Registry,
    service_registry: ServiceRegistry,
    ingress_pools: IngressPoolRegistry,
    provisioner: platform::NetworkProvisioner,
    bpf: NetworkBpfManager,
    discovery: ServiceDiscovery,
    snat_addresses: AsyncMutex<HashMap<Uuid, Vec<IpAddr>>>,
    #[cfg(target_os = "linux")]
    publisher_addresses: Arc<PublisherAddresses>,
    #[cfg(target_os = "linux")]
    selected_snat_addresses: AsyncMutex<HashMap<Uuid, SelectedSnatAddresses>>,
    active_networks: AsyncMutex<HashSet<Uuid>>,
    local_demand: AsyncMutex<HashSet<Uuid>>,
    realization_locks: AsyncMutex<HashMap<Uuid, Arc<AsyncMutex<()>>>>,
    vxlan_ifindex: AsyncMutex<HashMap<Uuid, u32>>,
    remote_fdb: AsyncMutex<HashMap<Uuid, HashMap<String, IpAddr>>>,
    flood_entries: AsyncMutex<HashMap<Uuid, HashSet<IpAddr>>>,
    attachment: PlatformAttachmentProvisioner,
    pending_forwarding: AsyncMutex<HashSet<Uuid>>,
    forwarding_events: AsyncMutex<Option<UnboundedReceiver<ForwardingEvent>>>,
    pending_specs: AsyncMutex<HashSet<Uuid>>,
    pending_ingress_pool_inputs: AsyncMutex<bool>,
    ingress_pool_generation: AsyncMutex<u64>,
    ingress_pool_change_notify: Arc<Notify>,
    wireguard: AsyncMutex<WireGuardUnderlayState>,
    wireguard_last_reconcile: AsyncMutex<Option<std::time::Instant>>,
    wireguard_retry_scheduled: AsyncMutex<bool>,
    attachments_root: AsyncMutex<Option<String>>,
    attachment_sync_notify: Option<Arc<Notify>>,
    network_demand_sync_notify: Option<Arc<Notify>>,
    reconcile_drift_interval: Duration,
    attachment_refresh_interval: Duration,
    wake: Notify,
    gossip_tx: Sender<Message>,
}

/// Construction inputs for one network controller instance.
///
/// The controller owns several long-lived stores and channels. Grouping those dependencies keeps
/// startup readable and avoids a constructor whose positional arguments are hard to audit.
pub struct NetworkControllerInit {
    pub registry: NetworkRegistry,
    pub cluster_registry: Registry,
    pub ingress_pools: IngressPoolRegistry,
    pub workload_store: WorkloadStore,
    pub service_registry: ServiceRegistry,
    pub node_id: Uuid,
    pub node_name: String,
    pub gossip_tx: Sender<Message>,
    pub forwarding_events: Option<UnboundedReceiver<ForwardingEvent>>,
    pub attachment_sync_notify: Option<Arc<Notify>>,
    pub network_demand_sync_notify: Option<Arc<Notify>>,
    pub reconcile_drift_interval: Option<Duration>,
    pub attachment_refresh_interval: Option<Duration>,
}

#[cfg(target_os = "linux")]
/// Return the canonical eBPF program bundle when dataplane attachment is enabled on Linux.
fn default_bpf_programs() -> Vec<BpfProgramSpec> {
    if !config::bpf_attach_enabled() {
        return Vec::new();
    }

    overlay_bpf_program_specs()
}

#[cfg(not(target_os = "linux"))]
/// Return no default eBPF programs on unsupported platforms.
fn default_bpf_programs() -> Vec<BpfProgramSpec> {
    Vec::new()
}

/// Inspect the resolver link even if discovery has yet to start after a daemon restart.
#[cfg(target_os = "linux")]
async fn local_host_access_addresses(network_id: Uuid) -> Result<Vec<IpAddr>> {
    use crate::network::attachment::host_access_host_iface_name;
    use nlink::netlink::{Connection, Route};

    let interface = host_access_host_iface_name(network_id);
    if !std::path::Path::new("/sys/class/net")
        .join(&interface)
        .try_exists()?
    {
        return Ok(Vec::new());
    }

    let route = Connection::<Route>::new()?;
    let addresses = route.get_addresses_by_name(interface.as_str()).await?;
    Ok(addresses
        .iter()
        .filter_map(|entry| entry.primary_address().copied())
        .collect())
}

/// Hosts without a kernel overlay provisioner have no resolver link to inspect.
#[cfg(not(target_os = "linux"))]
async fn local_host_access_addresses(_network_id: Uuid) -> Result<Vec<IpAddr>> {
    Ok(Vec::new())
}

/// Keep selected addresses until publication succeeds so a retry does not
/// consume another address from the assigned block.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct SelectedSnatAddresses {
    addresses: Vec<IpAddr>,
    assignment: Option<SnatAssignment>,
    exhausted: Option<AddressWait>,
    interface: Option<u32>,
}

#[cfg(target_os = "linux")]
impl SelectedSnatAddresses {
    /// An appended block can satisfy a request that exhausted the previous assignment.
    fn accept(
        &mut self,
        publisher: &PublisherAddresses,
        assignment: &SnatAssignment,
    ) -> Result<()> {
        if self.assignment.as_ref() != Some(assignment) {
            publisher.accept(assignment)?;
            self.assignment = Some(assignment.clone());
            self.exhausted = None;
        }
        Ok(())
    }

    /// Remember the selection across installation retries. Once all addresses are in use,
    /// wait until a hold expires or provisioning supplies another block.
    fn add_address(
        &mut self,
        publisher: &PublisherAddresses,
        assignment: &SnatAssignment,
        subnet: &str,
    ) -> Result<bool> {
        if let Some(wait) = self.exhausted
            && !wait.should_retry()?
        {
            return Ok(false);
        }

        match publisher.select(assignment, subnet, &self.addresses)? {
            Selection::Address(address) => {
                self.addresses.push(address);
                self.exhausted = None;
                Ok(true)
            }
            Selection::Exhausted(wait) => {
                self.exhausted = Some(wait);
                Ok(false)
            }
        }
    }
}

impl NetworkController {
    /// Identify the publisher whose local assignment is read by network inspection.
    pub(crate) fn reporting_node_id(&self) -> Uuid {
        self.inner.node_id
    }

    /// Read addresses installed by the publisher for network inspection and forwarding.
    pub(crate) async fn active_snat_addresses(&self, network_id: Uuid) -> Vec<IpAddr> {
        self.inner
            .snat_addresses
            .lock()
            .await
            .get(&network_id)
            .cloned()
            .unwrap_or_default()
    }

    /// Check the local overlay with every address writer paused. Save the exclusion
    /// under those same locks so no writer can allocate between the scan and installation.
    pub(crate) async fn check_snat_reservation(
        &self,
        change: &SnatReservationChange,
        install: bool,
    ) -> Result<()> {
        let network_id = change.network_id;
        let realization = self.realization_lock(network_id).await;
        let _realization = realization.lock().await;
        let exclusions = self.inner.registry.address_exclusions();
        let writers = exclusions.writers(network_id);
        let _writers = writers.allocations.write().await;

        let spec = self
            .inner
            .registry
            .get_spec(network_id)?
            .context("network not found")?;
        crate::network::snat::migration::check_spec(change, &spec)?;
        exclusions.check(change)?;

        let blocks = crate::network::snat::migration::blocks(&change.cidrs)?;
        writers.check_applications(&blocks)?;
        self.inner
            .registry
            .addresses
            .check_snat_reservation(network_id, &blocks)
            .await?;
        self.inner
            .registry
            .check_snat_task_addresses(network_id, self.inner.node_id, &blocks)?;

        let mut resolvers = local_host_access_addresses(network_id).await?;
        resolvers.extend(
            self.inner
                .discovery
                .local_resolver_address(network_id)
                .await,
        );
        for address in resolvers {
            if blocks.iter().any(|block| block.contains_address(address)) {
                anyhow::bail!("resolver still uses address {address}");
            }
        }

        for address in self.inner.discovery.programmed_vips(network_id).await? {
            if blocks.iter().any(|block| block.contains_address(address)) {
                anyhow::bail!("service VIP still uses address {address}");
            }
        }

        if install {
            exclusions.install(change)?;
        }

        Ok(())
    }

    #[allow(clippy::arc_with_non_send_sync)]
    /// Construct the network controller and all local platform adapters used by reconciliation.
    pub fn new(init: NetworkControllerInit) -> Result<Self> {
        let capacity = MapCapacityPlan::for_network(&config::global_config().network)?;
        Self::with_map_capacity(init, capacity)
    }

    /// Start reconciliation using the memory already set aside at bootstrap.
    #[allow(clippy::arc_with_non_send_sync)]
    pub(crate) fn with_map_capacity(
        init: NetworkControllerInit,
        capacity: MapCapacityPlan,
    ) -> Result<Self> {
        let NetworkControllerInit {
            registry,
            cluster_registry,
            ingress_pools,
            workload_store,
            service_registry,
            node_id,
            node_name,
            gossip_tx,
            forwarding_events,
            attachment_sync_notify,
            network_demand_sync_notify,
            reconcile_drift_interval,
            attachment_refresh_interval,
        } = init;
        let reconcile_drift_interval =
            reconcile_drift_interval.unwrap_or(DEFAULT_RECONCILE_DRIFT_INTERVAL);
        let attachment_refresh_interval =
            attachment_refresh_interval.unwrap_or(DEFAULT_ATTACHMENT_REFRESH_INTERVAL);
        if reconcile_drift_interval.is_zero() {
            return Err(anyhow!(
                "network reconcile drift interval must be greater than zero"
            ));
        }
        if attachment_refresh_interval.is_zero() {
            return Err(anyhow!(
                "network attachment refresh interval must be greater than zero"
            ));
        }
        let provisioner = platform::NetworkProvisioner::new()?;
        let attachment = PlatformAttachmentProvisioner::new().unwrap_or_else(|err| {
            warn!(target: "network", "failed to initialize attachment provisioner: {err}");
            PlatformAttachmentProvisioner::unavailable()
        });
        let bpf = NetworkBpfManager::with_capacity(capacity).unwrap_or_else(|err| {
            warn!(target: "network", "failed to initialize bpf manager: {err:#}");
            NetworkBpfManager::unavailable()
        });
        let ingress_pool_generation = ingress_pools.change_clock();
        let ingress_pool_change_notify = ingress_pools.change_notifier();

        let discovery = ServiceDiscovery::new(ServiceDiscoveryInit {
            registry: registry.clone(),
            cluster_registry: cluster_registry.clone(),
            ingress_pools: ingress_pools.clone(),
            workloads: workload_store,
            services: service_registry.clone(),
            bpf: bpf.clone(),
            health_monitor: cluster_registry.health_monitor(),
            local_node_id: node_id,
        });

        Ok(Self {
            inner: Arc::new(NetworkControllerInner {
                #[cfg(target_os = "linux")]
                publisher_addresses: Arc::new(PublisherAddresses::new(
                    registry.local_database.clone(),
                    node_id,
                )),
                registry,
                node_id,
                node_name,
                cluster_registry,
                service_registry,
                ingress_pools,
                provisioner,
                bpf,
                discovery,
                snat_addresses: AsyncMutex::new(HashMap::new()),
                #[cfg(target_os = "linux")]
                selected_snat_addresses: AsyncMutex::new(HashMap::new()),
                active_networks: AsyncMutex::new(HashSet::new()),
                local_demand: AsyncMutex::new(HashSet::new()),
                realization_locks: AsyncMutex::new(HashMap::new()),
                vxlan_ifindex: AsyncMutex::new(HashMap::new()),
                remote_fdb: AsyncMutex::new(HashMap::new()),
                flood_entries: AsyncMutex::new(HashMap::new()),
                attachment,
                pending_forwarding: AsyncMutex::new(HashSet::new()),
                forwarding_events: AsyncMutex::new(forwarding_events),
                pending_specs: AsyncMutex::new(HashSet::new()),
                pending_ingress_pool_inputs: AsyncMutex::new(false),
                ingress_pool_generation: AsyncMutex::new(ingress_pool_generation),
                ingress_pool_change_notify,
                wireguard: AsyncMutex::new(WireGuardUnderlayState::default()),
                wireguard_last_reconcile: AsyncMutex::new(None),
                wireguard_retry_scheduled: AsyncMutex::new(false),
                attachments_root: AsyncMutex::new(None),
                attachment_sync_notify,
                network_demand_sync_notify,
                reconcile_drift_interval,
                attachment_refresh_interval,
                wake: Notify::new(),
                gossip_tx,
            }),
        })
    }

    /// Spawn the long-running controller tasks on the current local executor.
    ///
    /// Bootstrap keeps the returned join handles so headless restart tests can
    /// abort the network controller cleanly before starting a replacement node
    /// with the same persisted state.
    pub fn spawn(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut tasks = Vec::with_capacity(4);
        tasks.push(self.spawn_forwarding_listener());
        let controller = self.clone();
        tasks.push(tokio::task::spawn_local(async move {
            controller.run().await;
        }));
        #[cfg(target_os = "linux")]
        if self.inner.provisioner.supports_resolver_bind() && config::nodeport_enabled() {
            let controller = self.clone();
            tasks.push(tokio::task::spawn_local(async move {
                controller.run_snat_growth().await;
            }));
            let controller = self.clone();
            tasks.push(tokio::task::spawn_local(async move {
                controller.run_nodeport_cleanup().await;
            }));
        }
        tasks
    }

    /// Request an immediate reconcile for the provided network identifier.
    pub async fn schedule_spec_change(&self, network_id: Uuid) {
        let mut guard = self.inner.pending_specs.lock().await;
        let inserted = guard.insert(network_id);
        drop(guard);
        if inserted {
            self.inner.wake.notify_one();
        }
    }

    /// Queue a recomputation of ingress-pool network demand after selector inputs change.
    pub async fn notify_ingress_pool_inputs_changed(&self) {
        let mut guard = self.inner.pending_ingress_pool_inputs.lock().await;
        if *guard {
            return;
        }
        *guard = true;
        drop(guard);
        self.inner.wake.notify_one();
    }

    /// Ensure each network has local dataplane resources before a runtime uses it.
    ///
    /// Replicated specs are control-plane intent: this method is the explicit demand gate that
    /// turns a spec into local bridge, VXLAN, BPF, discovery, and forwarding state. It is called
    /// by workload admission/attachment paths and is intentionally idempotent so repairs can reuse
    /// the same path.
    pub async fn ensure_networks_ready_for_local_use(&self, network_ids: &[Uuid]) -> Result<()> {
        for network_id in Self::sorted_unique_network_ids(network_ids) {
            self.ensure_network_ready_for_local_use(network_id).await?;
        }

        Ok(())
    }

    /// Adds the bridge classifiers to a newly provisioned TAP before guest boot.
    pub(crate) async fn ensure_runtime_port_programs(&self, network_id: Uuid) -> Result<()> {
        let lock = self.realization_lock(network_id).await;
        let _guard = lock.lock().await;
        let mut spec = self
            .inner
            .registry
            .get_spec(network_id)?
            .filter(|spec| !spec.is_deleted())
            .with_context(|| format!("network {network_id} disappeared during TAP setup"))?;
        let (plan, _) = self.prepare_plan(&mut spec).await?;
        let interfaces = self.build_interface_context(&plan)?;

        self.inner.bpf.ensure_network(&spec, &interfaces).await
    }

    /// Return the local node's effective network realization state without writing replicated rows.
    pub async fn local_realization_state(
        &self,
        network_id: Uuid,
    ) -> Result<NetworkLocalRealizationState> {
        let spec = self
            .inner
            .registry
            .get_spec(network_id)
            .with_context(|| format!("load network spec {network_id} for local state"))?;
        let spec_observed = spec.as_ref().is_some_and(|spec| !spec.is_deleted());
        let local_demand = self.local_network_demand_snapshot().await?;
        let has_local_demand = spec
            .as_ref()
            .is_some_and(|spec| self.spec_has_active_local_realization_demand(spec, &local_demand));
        let peer_state = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)
            .with_context(|| format!("load local peer state for network {network_id}"))?;
        let active = {
            let guard = self.inner.active_networks.lock().await;
            guard.contains(&network_id)
        };

        let wireguard_ready = match spec.as_ref() {
            Some(spec) => {
                let state = self.inner.wireguard.lock().await;
                self.wireguard_gate_allows_local_ready(spec, &state)
            }
            None => true,
        };

        Ok(Self::derive_local_realization_state(
            spec_observed,
            peer_state.as_ref(),
            has_local_demand,
            active,
            wireguard_ready,
        ))
    }

    /// Release local on-demand network realization once all local references are gone.
    ///
    /// This only tears down this node's dataplane and peer row. It never removes the replicated
    /// network spec or remote peers/attachments, so other participants keep operating normally.
    pub async fn release_idle_local_networks(&self, network_ids: &[Uuid]) -> Result<()> {
        for network_id in Self::sorted_unique_network_ids(network_ids) {
            let lock = self.realization_lock(network_id).await;
            let _guard = lock.lock().await;

            self.remove_explicit_local_demand(network_id).await;

            let Some(spec) =
                self.inner.registry.get_spec(network_id).with_context(|| {
                    format!("load network spec {network_id} for demand release")
                })?
            else {
                self.teardown_local_network_realization(network_id).await?;
                continue;
            };

            let local_demand = self.local_network_demand_snapshot().await?;
            if self.spec_has_active_local_realization_demand(&spec, &local_demand) {
                continue;
            }

            self.teardown_local_network_realization(network_id).await?;
        }

        Ok(())
    }

    /// Tear down active local on-demand networks whose demand disappeared out-of-band.
    ///
    /// Normal task and service paths call `release_idle_local_networks` directly. This periodic
    /// safety net covers replicated attachment removals or service status changes that arrive
    /// through anti-entropy without running the local event-side release hook.
    async fn release_idle_active_networks(&self) -> Result<usize> {
        let mut candidates = {
            let guard = self.inner.active_networks.lock().await;
            guard.clone()
        };
        for peer in self
            .inner
            .registry
            .list_peer_states(None)
            .context("list local peer rows for idle release")?
        {
            if peer.peer_id == self.inner.node_id {
                candidates.insert(peer.network_id);
            }
        }
        if candidates.is_empty() {
            return Ok(0);
        }

        // Cache only ingress-derived demand for the batch. Local workload demand is re-read per
        // candidate below because task teardown can remove the last attachment while this sweep is
        // in flight. A stale local positive would otherwise suppress the required release.
        let ingress_pool_demand = self.ingress_pool_network_demand_snapshot()?;
        let local_node_active = self.local_node_is_active_cluster_member();
        let mut released = 0usize;
        let candidates = candidates.into_iter().collect::<Vec<_>>();
        for network_id in Self::sorted_unique_network_ids(&candidates) {
            let lock = self.realization_lock(network_id).await;
            let _guard = lock.lock().await;

            let Some(spec) = self
                .inner
                .registry
                .get_spec(network_id)
                .with_context(|| format!("load network spec {network_id} for idle release"))?
            else {
                self.teardown_local_network_realization(network_id).await?;
                released = released.saturating_add(1);
                continue;
            };

            if local_node_active
                && (spec.realizes_on_all_nodes()
                    || ingress_pool_demand.contains(&network_id)
                    || self.has_current_local_workload_demand(network_id).await?)
            {
                continue;
            }

            self.teardown_local_network_realization(network_id).await?;
            released = released.saturating_add(1);
        }

        Ok(released)
    }

    /// Queue demanded local networks that have not reached local Ready state.
    async fn queue_missing_local_demand_networks(&self) -> Result<usize> {
        let local_demand = self.local_network_demand_snapshot().await?;
        if local_demand.is_empty() {
            return Ok(0);
        }

        let mut queued = 0usize;
        let demand = local_demand.into_iter().collect::<Vec<_>>();
        for network_id in Self::sorted_unique_network_ids(&demand) {
            if self.local_network_ready(network_id).await? {
                continue;
            }
            self.schedule_spec_change(network_id).await;
            queued = queued.saturating_add(1);
        }

        Ok(queued)
    }

    /// Reconcile local on-demand realization after sync applies demand-shaping domains.
    ///
    /// Service, ingress-pool, and peer deltas can add or remove derived local demand without going
    /// through the local service/topology write paths. This keeps anti-entropy convergence prompt
    /// while preserving the non-durable pending queues as wake/debounce state only.
    async fn reconcile_synced_network_demand(&self) -> Result<()> {
        self.reconcile_ingress_pool_store_change().await?;
        self.reconcile_pending_ingress_pool_inputs().await?;
        self.queue_missing_local_demand_networks().await?;
        self.reconcile_pending_specs().await?;
        self.release_idle_active_networks().await?;
        Ok(())
    }

    /// Reconcile queued ingress-pool input changes and release demand that disappeared.
    ///
    /// Peer labels, readiness, and scheduling state can change which nodes an ingress pool selects.
    /// `reconcile_pending_specs` handles both newly demanded and newly undemanded queued networks,
    /// but a stale positive demand snapshot can skip release if it runs before all selector inputs
    /// have converged locally. Running the idle-release sweep after the queued reconcile gives the
    /// controller a second, current-state check without waiting for the periodic refresh tick.
    async fn reconcile_local_ingress_pool_input_change(&self) -> Result<()> {
        let queued = self.reconcile_pending_ingress_pool_inputs().await?;
        if queued == 0 {
            return Ok(());
        }

        self.queue_missing_local_demand_networks().await?;
        self.reconcile_pending_specs().await?;
        self.release_idle_active_networks().await?;
        Ok(())
    }

    /// Wait for a local overlay to be ready before admitting a workload.
    async fn ensure_network_ready_for_local_use(&self, network_id: Uuid) -> Result<()> {
        let lock = self.realization_lock(network_id).await;
        {
            let _guard = lock.lock().await;
            self.refresh_admission_readiness_gate(network_id).await?;
            if self.local_network_ready(network_id).await? {
                return Ok(());
            }

            self.add_explicit_local_demand(network_id).await;
            self.schedule_spec_change(network_id).await;
        }

        info!(
            target: "network",
            network = %network_id,
            timeout_ms = LOCAL_REALIZATION_ADMISSION_TIMEOUT.as_millis() as u64,
            "waiting for local network realization before workload admission"
        );

        let deadline = std::time::Instant::now() + LOCAL_REALIZATION_ADMISSION_TIMEOUT;
        let mut attempts = 0usize;
        let last_error = loop {
            let attempt_error = {
                let _guard = lock.lock().await;
                if self.local_network_ready(network_id).await? {
                    return Ok(());
                }

                self.add_explicit_local_demand(network_id).await;
                attempts = attempts.saturating_add(1);
                match self.realize_network_once_for_local_use(network_id).await {
                    Ok(()) if self.local_network_ready(network_id).await? => return Ok(()),
                    Ok(()) => anyhow!("network {network_id} reconciliation did not reach Ready"),
                    Err(err) => err,
                }
            };

            let now = std::time::Instant::now();
            if now >= deadline {
                break attempt_error;
            }

            self.schedule_spec_change(network_id).await;
            let remaining = deadline.saturating_duration_since(now);
            let delay = if remaining < LOCAL_REALIZATION_RETRY_INTERVAL {
                remaining
            } else {
                LOCAL_REALIZATION_RETRY_INTERVAL
            };
            sleep(delay).await;
        };

        let _guard = lock.lock().await;
        if self.local_network_ready(network_id).await? {
            return Ok(());
        }
        if !self.has_local_attachment_demand(network_id)? {
            self.remove_explicit_local_demand(network_id).await;
        }

        self.update_peer_state_error(network_id, format!("{last_error:#}"))
            .await?;
        Err(last_error.context(format!(
            "timed out waiting for local network {network_id} realization after {attempts} attempt(s)"
        )))
    }

    /// Attempt realization with the network lock held so background updates cannot race admission.
    async fn realize_network_once_for_local_use(&self, network_id: Uuid) -> Result<()> {
        let spec = self
            .inner
            .registry
            .get_spec(network_id)
            .with_context(|| format!("load network spec {network_id} for local realization"))?
            .ok_or_else(|| anyhow!("network {network_id} not found"))?;
        if spec.is_deleted() {
            anyhow::bail!("network {network_id} is deleted");
        }

        let _ = self.mark_peer_configuring(network_id).await?;
        let _ = self.reconcile_wireguard_underlay().await?;
        self.reconcile_network(spec).await
    }

    /// Refresh local-only gates that can invalidate a previously ready dataplane.
    ///
    /// Admission normally hits an already-active network and would otherwise trust the last
    /// replicated peer row. WireGuard scope changes are node-local runtime state, so refresh them
    /// before accepting a workload onto an existing VXLAN network. When the gate changes, force the
    /// normal realization path to rebuild or revalidate the dataplane before the task starts.
    async fn refresh_admission_readiness_gate(&self, network_id: Uuid) -> Result<()> {
        let Some(spec) = self
            .inner
            .registry
            .get_spec(network_id)
            .with_context(|| format!("load network spec {network_id} for admission gate"))?
        else {
            return Ok(());
        };
        if spec.is_deleted() {
            return Ok(());
        }
        if !spec.driver.requires_wireguard_underlay() {
            return Ok(());
        }

        if self.reconcile_wireguard_underlay().await? {
            self.prepare_for_dataplane_rebuild(network_id).await?;
        }

        Ok(())
    }

    /// Return a stable per-network lock used to serialize local realization/teardown.
    async fn realization_lock(&self, network_id: Uuid) -> Arc<AsyncMutex<()>> {
        let mut guard = self.inner.realization_locks.lock().await;
        guard
            .entry(network_id)
            .or_insert_with(|| Arc::new(AsyncMutex::new(())))
            .clone()
    }

    /// Sort and deduplicate network ids so multi-network operations take locks consistently.
    fn sorted_unique_network_ids(network_ids: &[Uuid]) -> Vec<Uuid> {
        let mut unique = network_ids.to_vec();
        unique.sort_unstable();
        unique.dedup();
        unique
    }

    /// Record transient local demand that exists before a durable attachment row is written.
    async fn add_explicit_local_demand(&self, network_id: Uuid) {
        let mut guard = self.inner.local_demand.lock().await;
        guard.insert(network_id);
    }

    /// Remove transient local demand after attachment teardown or failed realization.
    async fn remove_explicit_local_demand(&self, network_id: Uuid) {
        let mut guard = self.inner.local_demand.lock().await;
        guard.remove(&network_id);
    }

    /// Return whether the local dataplane and resolver runtime are already ready.
    async fn local_network_ready(&self, network_id: Uuid) -> Result<bool> {
        let active = {
            let guard = self.inner.active_networks.lock().await;
            guard.contains(&network_id)
        };
        if !active {
            return Ok(false);
        }

        let Some(spec) = self
            .inner
            .registry
            .get_spec(network_id)
            .with_context(|| format!("load network spec {network_id} for local readiness"))?
        else {
            return Ok(false);
        };
        if spec.is_deleted() {
            return Ok(false);
        }

        {
            let state = self.inner.wireguard.lock().await;
            if !self.wireguard_gate_allows_local_ready(&spec, &state) {
                return Ok(false);
            }
        }

        let peer_ready = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            .is_some_and(|state| state.is_ready());
        if !peer_ready {
            return Ok(false);
        }

        if self.inner.provisioner.supports_resolver_bind()
            && !self.inner.discovery.has_network_runtime(network_id).await
        {
            return Ok(false);
        }

        Ok(true)
    }

    /// Keep a VXLAN network out of Ready until its local tunnel and scoped peers are ready.
    fn wireguard_gate_allows_local_ready(
        &self,
        spec: &NetworkSpecValue,
        state: &WireGuardUnderlayState,
    ) -> bool {
        if !config::wireguard_enabled() || !spec.driver.requires_wireguard_underlay() {
            return true;
        }

        state.ready(self.inner.provisioner.supports_resolver_bind())
    }

    /// Refresh discovery-derived VIP and NodePort publication for one network immediately.
    pub async fn refresh_publication(&self, network_id: Uuid) {
        if let Err(err) = self.inner.discovery.refresh_network(network_id).await {
            warn!(
                target: "network",
                network = %network_id,
                "publication refresh failed: {err:#}"
            );
        }
    }

    /// Keep discovery from repairing a backend table while a test checks how NodePort handles its loss.
    #[cfg(feature = "testkit")]
    pub async fn pause_publication(&self, network_id: Uuid) -> Result<impl Drop> {
        self.inner.discovery.pause_publication(network_id).await
    }

    /// Return whether all dependency backends are visible through local service discovery.
    ///
    /// Scheduler admission invokes this only after local network realization succeeds. Keeping the
    /// check in the controller lets the target node use the same discovery catalog that answers DNS
    /// and programs VIP/NodePort state.
    pub async fn service_dependencies_ready(
        &self,
        requirements: &[NetworkServiceDependencyRequirement],
    ) -> Result<bool> {
        for requirement in requirements {
            if !self
                .inner
                .discovery
                .service_dependency_ready(
                    requirement,
                    self.inner.provisioner.supports_resolver_bind(),
                )
                .await?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Return the local NodePort manager used by network discovery and public-service publication.
    pub fn nodeport_manager(&self) -> NodePortManager {
        self.inner.discovery.nodeport_manager()
    }

    /// Report the budget and occupancy of the node's overlay maps.
    pub(crate) fn load_balancer_status(&self) -> crate::network::lb::LoadBalancerStatus {
        self.inner.discovery.load_balancer_status()
    }

    /// Tombstone network runtime rows owned by a peer that left the cluster.
    pub async fn retire_left_peer_runtime_state(&self, peer_id: Uuid) -> Result<(usize, usize)> {
        let view = self.inner.cluster_registry.cluster_view().active_view();
        let peer_states = self
            .inner
            .registry
            .list_peer_states(None)
            .context("list network peer states for left peer cleanup")?;
        let attachments = self
            .inner
            .registry
            .list_attachments(None)
            .context("list network attachments for left peer cleanup")?;
        let mut affected_networks = HashSet::new();
        let mut removed_peer_states = 0usize;
        let mut removed_attachments = 0usize;

        for state in peer_states {
            if state.peer_id != peer_id {
                continue;
            }

            // Peer-state rows drive network peer counts and host-access forwarding. Removing them
            // here keeps `networks list` aligned with topology after a graceful leave.
            affected_networks.insert(state.network_id);
            self.inner
                .registry
                .remove_peer_state(state.id)
                .await
                .with_context(|| {
                    format!(
                        "remove network peer state {} for left peer {}",
                        state.id, peer_id
                    )
                })?;
            self.send_event(view, NetworkEvent::PeerRemove(state.id))
                .await;
            removed_peer_states = removed_peer_states.saturating_add(1);
        }

        for attachment in attachments {
            if attachment.node_id != peer_id {
                continue;
            }

            // Attachments are workload-scoped rows, but the left peer is the only node that could
            // ever realize them. Tombstone them so discovery and remote FDB state converge.
            affected_networks.insert(attachment.network_id);
            self.inner
                .registry
                .remove_attachment(attachment.id)
                .await
                .with_context(|| {
                    format!(
                        "remove network attachment {} for left peer {}",
                        attachment.id, peer_id
                    )
                })?;
            removed_attachments = removed_attachments.saturating_add(1);
        }

        for network_id in affected_networks {
            // The rows are gone now; force local derived state to observe the deletion instead of
            // waiting for the slower attachment-root drift sweep.
            self.schedule_forwarding_refresh(network_id).await;
            self.refresh_publication(network_id).await;
        }

        let _ = self.reconcile_wireguard_underlay().await?;
        Ok((removed_peer_states, removed_attachments))
    }

    /// Returns the address of the running DNS listener so workloads can detect a resolver change.
    pub(crate) async fn local_resolver_address(&self, network: Uuid) -> Option<IpAddr> {
        self.inner.discovery.local_resolver_address(network).await
    }

    /// Return node-local public endpoint snapshots derived by service discovery refreshes.
    pub async fn public_endpoint_snapshots(&self) -> Vec<PublicEndpointSnapshot> {
        self.inner.discovery.public_endpoint_snapshots().await
    }

    /// Publish a network event onto the gossip plane so peers converge replicated network state.
    async fn send_event(&self, view: ClusterViewId, event: NetworkEvent) {
        let tx = self.inner.gossip_tx.clone();
        if let Err(err) = tx
            .send(Message::Network {
                id: Uuid::new_v4(),
                event,
                view,
            })
            .await
        {
            warn!(target: "network", "failed to broadcast network gossip: {err}");
        }
    }

    /// Return true when durable local attachment rows still demand a network.
    fn has_local_attachment_demand(&self, network_id: Uuid) -> Result<bool> {
        Ok(self
            .inner
            .registry
            .list_attachments(Some(network_id))?
            .into_iter()
            .any(|attachment| {
                attachment.node_id == self.inner.node_id
                    && !matches!(attachment.state, NetworkAttachmentState::Removing)
            }))
    }

    /// Return true when current in-flight starts or durable local attachments demand a network.
    async fn has_current_local_workload_demand(&self, network_id: Uuid) -> Result<bool> {
        {
            let guard = self.inner.local_demand.lock().await;
            if guard.contains(&network_id) {
                return Ok(true);
            }
        }

        self.has_local_attachment_demand(network_id)
    }

    /// Collect local demand from in-flight starts and durable local attachment rows.
    async fn local_network_demand_snapshot(&self) -> Result<HashSet<Uuid>> {
        let mut demand = {
            let guard = self.inner.local_demand.lock().await;
            guard.clone()
        };

        for attachment in self
            .inner
            .registry
            .list_attachments(None)
            .context("list local attachment demand")?
        {
            if attachment.node_id == self.inner.node_id
                && !matches!(attachment.state, NetworkAttachmentState::Removing)
            {
                demand.insert(attachment.network_id);
            }
        }

        demand.extend(self.ingress_pool_network_demand_snapshot()?);

        Ok(demand)
    }

    /// Collect local network demand created by public ingress pools that select this node.
    fn ingress_pool_network_demand_snapshot(&self) -> Result<HashSet<Uuid>> {
        let service_specs = self
            .inner
            .service_registry
            .list()
            .context("list service specs for ingress pool network demand")?;
        let pool_networks = Self::referenced_ingress_pool_networks(&service_specs);
        if pool_networks.is_empty() {
            return Ok(HashSet::new());
        }

        let pools = self.load_ingress_pool_specs(pool_networks.keys())?;
        if pools.is_empty() {
            return Ok(HashSet::new());
        }

        let candidates = self.ingress_pool_candidate_nodes()?;
        Ok(Self::collect_ingress_pool_network_demand(
            &pool_networks,
            &pools,
            &candidates,
            self.inner.node_id,
        ))
    }

    /// Load the replicated ingress pool specs referenced by service public-ingress policies.
    fn load_ingress_pool_specs<'a>(
        &self,
        pool_names: impl Iterator<Item = &'a String>,
    ) -> Result<HashMap<String, IngressPoolSpecValue>> {
        let mut pools = HashMap::new();
        for pool_name in pool_names {
            if let Some(pool) = self
                .inner
                .ingress_pools
                .get_by_name(pool_name)
                .with_context(|| format!("load ingress pool '{pool_name}' for network demand"))?
            {
                pools.insert(pool_name.clone(), pool);
            }
        }
        Ok(pools)
    }

    /// Build scheduler-visible ingress pool candidates from converged peer metadata.
    fn ingress_pool_candidate_nodes(&self) -> Result<Vec<PlacementNode>> {
        let health_snapshot = self.inner.cluster_registry.health_monitor().snapshot();
        let peers = self
            .inner
            .cluster_registry
            .peer_values_snapshot()
            .context("load peer metadata for ingress pool network demand")?;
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

    /// Return networks whose public ports reference each ingress pool.
    fn referenced_ingress_pool_networks(
        service_specs: &[ServiceSpecValue],
    ) -> HashMap<String, HashSet<Uuid>> {
        let mut pool_networks: HashMap<String, HashSet<Uuid>> = HashMap::new();
        for spec in service_specs {
            if !Self::service_reserves_public_ingress_network(spec.status()) {
                continue;
            }
            for template in &spec.task_templates {
                if template.public_port().is_none() {
                    continue;
                }
                let PublicIngressPolicy::IngressPool { pool } = &template.public_ingress else {
                    continue;
                };
                let pool_name = pool.trim();
                if pool_name.is_empty() {
                    continue;
                }
                let networks = pool_networks.entry(pool_name.to_string()).or_default();
                networks.extend(template.networks.iter().map(|network| network.network_id));
            }
        }
        pool_networks
    }

    /// Return whether a service status still needs its public ingress networks realized.
    fn service_reserves_public_ingress_network(status: ServiceStatus) -> bool {
        !matches!(status, ServiceStatus::Stopping | ServiceStatus::Stopped)
    }

    /// Select networks that this node must realize because a ready ingress pool chose it.
    fn collect_ingress_pool_network_demand(
        pool_networks: &HashMap<String, HashSet<Uuid>>,
        pools: &HashMap<String, IngressPoolSpecValue>,
        candidates: &[PlacementNode],
        local_node_id: Uuid,
    ) -> HashSet<Uuid> {
        let mut demand = HashSet::new();
        for (pool_name, network_ids) in pool_networks {
            let Some(pool) = pools.get(pool_name) else {
                continue;
            };
            let selection = select_ingress_pool_nodes(pool, candidates);
            if !selection.is_ready()
                || !selection
                    .selected_nodes
                    .iter()
                    .any(|node| node.node_id == local_node_id)
            {
                continue;
            }
            demand.extend(network_ids.iter().copied());
        }
        demand
    }

    /// Return whether a spec currently requires local dataplane realization on this node.
    fn spec_has_local_realization_demand(
        spec: &NetworkSpecValue,
        local_demand: &HashSet<Uuid>,
    ) -> bool {
        !spec.is_deleted() && (spec.realizes_on_all_nodes() || local_demand.contains(&spec.id))
    }

    /// Return whether this active node should currently realize a spec locally.
    fn spec_has_active_local_realization_demand(
        &self,
        spec: &NetworkSpecValue,
        local_demand: &HashSet<Uuid>,
    ) -> bool {
        // `all_nodes` means "all active members", not "a daemon that already left but has not
        // exited yet". Gate every local realization decision on self-membership so a graceful
        // leave tears down local network state instead of re-creating it on the next drift pass.
        self.local_node_is_active_cluster_member()
            && Self::spec_has_local_realization_demand(spec, local_demand)
    }

    /// Derive the local realization state from spec visibility, demand, peer state, and activity.
    fn derive_local_realization_state(
        spec_observed: bool,
        peer_state: Option<&NetworkPeerStateValue>,
        has_local_demand: bool,
        active: bool,
        wireguard_ready: bool,
    ) -> NetworkLocalRealizationState {
        if !spec_observed {
            return match peer_state.map(|state| state.state) {
                Some(NetworkPeerState::Error) => NetworkLocalRealizationState::Error,
                Some(NetworkPeerState::Removing) => NetworkLocalRealizationState::Removing,
                _ => NetworkLocalRealizationState::MissingSpec,
            };
        }

        let Some(peer_state) = peer_state else {
            return if has_local_demand {
                NetworkLocalRealizationState::Configuring
            } else {
                NetworkLocalRealizationState::Observed
            };
        };

        if peer_state.error.is_some() || peer_state.state == NetworkPeerState::Error {
            return NetworkLocalRealizationState::Error;
        }

        match peer_state.state {
            NetworkPeerState::Ready if active && wireguard_ready => {
                NetworkLocalRealizationState::Ready
            }
            NetworkPeerState::Ready
            | NetworkPeerState::Configuring
            | NetworkPeerState::AwaitingSpec => NetworkLocalRealizationState::Configuring,
            NetworkPeerState::Error => NetworkLocalRealizationState::Error,
            NetworkPeerState::Removing => NetworkLocalRealizationState::Removing,
        }
    }

    /// List every non-deleted network that currently expects a local dataplane reconcile.
    ///
    /// WireGuard failures are global to the node, but deployment gating still happens per network
    /// through `NetworkPeerState`. This helper gives the controller the network identifiers that
    /// must be marked `Error` when encrypted underlay setup is blocked.
    async fn active_network_ids(&self) -> Result<Vec<Uuid>> {
        let local_demand = self.local_network_demand_snapshot().await?;
        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for wireguard scope")?;
        Ok(specs
            .into_iter()
            .filter(|spec| self.spec_has_active_local_realization_demand(spec, &local_demand))
            .map(|spec| spec.id)
            .collect())
    }

    /// List VXLAN networks where the local peer is joining or already participating.
    async fn active_vxlan_network_ids(&self) -> Result<Vec<Uuid>> {
        let vxlan_networks: HashSet<Uuid> = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for active vxlan scope")?
            .into_iter()
            .filter(|spec| !spec.is_deleted() && spec.driver.requires_wireguard_underlay())
            .map(|spec| spec.id)
            .collect();
        if vxlan_networks.is_empty() {
            return Ok(Vec::new());
        }

        let states = self
            .inner
            .registry
            .list_peer_states(None)
            .context("list peer states for active vxlan scope")?;
        let mut network_ids = states
            .into_iter()
            .filter(|state| {
                state.peer_id == self.inner.node_id
                    && state.state.is_participating()
                    && vxlan_networks.contains(&state.network_id)
            })
            .map(|state| state.network_id)
            .collect::<Vec<_>>();
        network_ids.sort_unstable();
        network_ids.dedup();
        Ok(network_ids)
    }

    /// Return whether this node is currently joining or participating in a network dataplane.
    fn local_peer_participates(&self, network_id: Uuid) -> Result<bool> {
        Ok(self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            .is_some_and(|state| state.state.is_participating()))
    }

    /// Queue WireGuard and forwarding refresh after peer membership changes on a local network.
    pub async fn refresh_peer_membership(&self, network_id: Uuid) {
        self.refresh_publication(network_id).await;

        match self.local_peer_participates(network_id) {
            Ok(true) => {
                let mut guard = self.inner.pending_forwarding.lock().await;
                let inserted = guard.insert(network_id);
                drop(guard);
                if inserted {
                    self.inner.wake.notify_one();
                }
            }
            Ok(false) => {}
            Err(err) => {
                warn!(
                    target: "network",
                    network = %network_id,
                    "failed to inspect local peer state after membership gossip: {err:#}"
                );
            }
        }
    }

    /// Compute the remote peer set that must participate in the encrypted VXLAN underlay.
    async fn desired_wireguard_peers(&self) -> Result<HashSet<Uuid>> {
        if !config::wireguard_enabled() {
            return Ok(HashSet::new());
        }

        let mut peers = self
            .inner
            .registry
            .wireguard_scope_peers(self.inner.node_id)
            .context("derive scoped wireguard peers")?;
        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for all-nodes wireguard scope")?;
        let peer_snapshot = self
            .inner
            .cluster_registry
            .peer_values_snapshot()
            .context("load peer metadata for all-nodes wireguard scope")?;
        peers.extend(Self::all_nodes_wireguard_scope_peers(
            &specs,
            &peer_snapshot,
            self.inner.node_id,
        ));
        Ok(peers)
    }

    /// Return visible peers that must join WireGuard because an all-nodes VXLAN exists.
    fn all_nodes_wireguard_scope_peers(
        specs: &[NetworkSpecValue],
        peers: &[(Uuid, PeerValue)],
        local_node_id: Uuid,
    ) -> HashSet<Uuid> {
        let has_all_nodes_vxlan = specs.iter().any(|spec| {
            !spec.is_deleted()
                && spec.realizes_on_all_nodes()
                && spec.driver.requires_wireguard_underlay()
        });
        if !has_all_nodes_vxlan {
            return HashSet::new();
        }
        // A self-left process can still observe active remote peers in its local store. Do not let
        // that stale process keep a WireGuard full-mesh scope alive for all-nodes VXLAN networks.
        if !peers.iter().any(|(peer_id, peer)| {
            *peer_id == local_node_id && peer.is_active() && peer.readiness.is_ready()
        }) {
            return HashSet::new();
        }

        peers
            .iter()
            .filter(|(peer_id, peer)| {
                *peer_id != local_node_id && peer.is_active() && peer.readiness.is_ready()
            })
            .map(|(peer_id, _)| *peer_id)
            .collect()
    }

    /// Ensure local VXLAN demand is visible before deriving peer-state based WireGuard scope.
    async fn mark_vxlan_scope_participation(
        &self,
        specs: &[NetworkSpecValue],
        local_demand: &HashSet<Uuid>,
    ) -> Result<()> {
        for spec in specs {
            if !spec.driver.requires_wireguard_underlay()
                || !self.spec_has_active_local_realization_demand(spec, local_demand)
            {
                continue;
            }
            let participates = self
                .inner
                .registry
                .get_peer_state(spec.id, self.inner.node_id)?
                .is_some_and(|state| state.state.is_participating() && state.error.is_none());
            if !participates {
                let _ = self.mark_peer_configuring(spec.id).await?;
            }
        }

        Ok(())
    }

    /// Block readiness when peer scope changes before the next WireGuard configuration.
    /// Keep the local tunnel address so changes to the peer list do not replace VXLAN links.
    async fn refresh_debounced_wireguard_gate(&self, desired_peer_ids: &HashSet<Uuid>) -> bool {
        let mut guard = self.inner.wireguard.lock().await;
        let desired_count = desired_peer_ids.len();
        let scope_changed = guard.required_peer_count != desired_count
            || guard.configured_peer_ids != *desired_peer_ids;
        if !scope_changed {
            return false;
        }

        guard.required_peer_count = desired_count;
        guard
            .configured_peer_ids
            .retain(|peer| desired_peer_ids.contains(peer));
        guard.scoped_peers_ready = false;
        true
    }

    /// Reset cached underlay state and mark active networks as blocked by WireGuard.
    ///
    /// The controller uses peer-state `Error` rows to keep scheduling and deployment from routing
    /// traffic onto plaintext or partially configured underlays.
    async fn fail_wireguard_reconcile(&self, message: &str) -> Result<()> {
        {
            let mut guard = self.inner.wireguard.lock().await;
            *guard = WireGuardUnderlayState::default();
        }

        for network_id in self.active_vxlan_network_ids().await? {
            self.update_peer_state_error(network_id, message.to_string())
                .await?;
        }

        Ok(())
    }

    /// Reconcile the mandatory WireGuard underlay used to encrypt VXLAN traffic.
    ///
    /// When WireGuard is enabled, a network may not advance to `Ready` until its scoped encrypted
    /// underlay is available. Any failure here is surfaced through per-network error state instead
    /// of silently falling back to plaintext.
    async fn reconcile_wireguard_underlay(&self) -> Result<bool> {
        // Admission and background reconciliation share one WireGuard device. A debounced
        // peer update must not be overwritten by a kernel apply that started earlier.
        let mut last_reconcile = self.inner.wireguard_last_reconcile.lock().await;
        let desired_peer_ids = match self.desired_wireguard_peers().await {
            Ok(peers) => peers,
            Err(err) => {
                let message = format!("failed to derive mandatory wireguard peer scope: {err:#}");
                self.fail_wireguard_reconcile(&message).await?;
                return Err(err.context("derive mandatory wireguard peer scope"));
            }
        };

        // Several paths can request WireGuard reconciliation in a single controller tick.
        let now = std::time::Instant::now();
        if let Some(last) = *last_reconcile
            && let Some(remaining) =
                WIREGUARD_RECONCILE_DEBOUNCE.checked_sub(now.saturating_duration_since(last))
        {
            self.schedule_wireguard_retry(remaining).await;
            return Ok(self
                .refresh_debounced_wireguard_gate(&desired_peer_ids)
                .await);
        }
        *last_reconcile = Some(now);

        let previous = { self.inner.wireguard.lock().await.clone() };
        match wireguard::ensure_wireguard_underlay(
            &self.inner.cluster_registry,
            self.inner.node_id,
            &desired_peer_ids,
            Some(previous),
        )
        .await
        {
            Ok(state) => {
                crate::observability::metrics::set_wireguard_underlay(
                    state.tunnel_ip.is_some(),
                    state.required_peer_count,
                    state.configured_peer_ids.len(),
                );
                let mut guard = self.inner.wireguard.lock().await;
                let changed = guard.scoped_peers_ready != state.scoped_peers_ready
                    || guard.required_peer_count != state.required_peer_count
                    || guard.tunnel_ip != state.tunnel_ip
                    || guard.ifname != state.ifname
                    || guard.configured_peer_ids != state.configured_peer_ids;
                if changed {
                    debug!(
                        target: "network",
                        scoped_peers_ready = state.scoped_peers_ready,
                        required_peers = state.required_peer_count,
                        ifname = %state.ifname,
                        tunnel_ip = ?state.tunnel_ip,
                        peers = state.configured_peer_ids.len(),
                        "wireguard underlay state updated"
                    );
                }
                *guard = state;
                Ok(changed)
            }
            Err(err) => {
                crate::observability::metrics::record_network_reconcile_failure("startup_state");
                warn!(
                    target: "network",
                    "wireguard underlay reconcile failed; blocking encrypted network provisioning: {err:#}"
                );
                let message = format!("wireguard underlay reconcile failed: {err:#}");
                self.fail_wireguard_reconcile(&message).await?;
                Err(err.context("reconcile mandatory wireguard underlay"))
            }
        }
    }

    /// Requeue network reconciliation after the WireGuard debounce window elapses.
    ///
    /// Peer metadata can become ready immediately after a failed underlay reconcile. Without a
    /// delayed requeue, the controller would keep the stale underlay state until the slow drift
    /// sweep fires, which unnecessarily delays network readiness by up to one minute. We keep the
    /// retry bounded so persistent kernel/configuration failures still fall back to the normal
    /// periodic sweep instead of spinning forever.
    async fn schedule_wireguard_retry(&self, delay: Duration) {
        let mut guard = self.inner.wireguard_retry_scheduled.lock().await;
        if *guard {
            return;
        }
        *guard = true;
        drop(guard);

        let controller = self.clone();
        tokio::task::spawn_local(async move {
            let mut next_delay = delay;
            for _ in 0..WIREGUARD_RECONCILE_RETRY_LIMIT {
                tokio::time::sleep(next_delay).await;

                if let Err(err) = controller.schedule_active_network_reconcile().await {
                    warn!(
                        target: "network",
                        "failed to requeue network reconcile after wireguard debounce: {err:#}"
                    );
                    break;
                }

                let state = { controller.inner.wireguard.lock().await.clone() };
                let kernel_provisioning = controller.inner.provisioner.supports_resolver_bind();
                if !config::wireguard_enabled() || state.ready(kernel_provisioning) {
                    break;
                }

                next_delay = WIREGUARD_RECONCILE_DEBOUNCE;
            }

            let mut guard = controller.inner.wireguard_retry_scheduled.lock().await;
            *guard = false;
        });
    }

    /// Recheck active overlays after WireGuard changes its device or its peer list.
    /// Peer changes update forwarding, while device changes may require a new VXLAN link.
    async fn schedule_active_network_reconcile(&self) -> Result<()> {
        let active = self.active_network_ids().await?;
        if active.is_empty() {
            return Ok(());
        }
        self.queue_immediate_reconcile(active).await?;
        Ok(())
    }

    /// Queue network specs for immediate in-process reconcile.
    ///
    /// This queue is only a non-durable wake/debounce mechanism. Every queued network must remain
    /// recoverable from replicated registries, so losing this set during a crash only delays work
    /// until startup recovery or the periodic drift/refresh paths recompute demand.
    async fn queue_immediate_reconcile<I>(&self, network_ids: I) -> Result<usize>
    where
        I: IntoIterator<Item = Uuid>,
    {
        let mut pending = self.inner.pending_specs.lock().await;
        let mut inserted = false;
        let mut inserted_count = 0usize;
        for network_id in network_ids {
            if pending.insert(network_id) {
                inserted = true;
                inserted_count = inserted_count.saturating_add(1);
            }
        }
        drop(pending);

        if inserted {
            self.inner.wake.notify_one();
        }

        Ok(inserted_count)
    }

    /// Queue all networks whose local demand depends on ingress-pool selection.
    async fn schedule_referenced_ingress_pool_networks(&self) -> Result<usize> {
        let services = self
            .inner
            .service_registry
            .list()
            .context("list services for ingress-pool network reconcile")?;
        let network_ids = Self::referenced_ingress_pool_networks(&services)
            .into_values()
            .flatten()
            .collect::<HashSet<_>>();
        if network_ids.is_empty() {
            return Ok(0);
        }

        self.queue_immediate_reconcile(network_ids).await
    }

    /// Recompute ingress-pool network demand when peer metadata changes selected nodes.
    async fn reconcile_pending_ingress_pool_inputs(&self) -> Result<usize> {
        let dirty = {
            let mut guard = self.inner.pending_ingress_pool_inputs.lock().await;
            if !*guard {
                false
            } else {
                *guard = false;
                true
            }
        };
        if !dirty {
            return Ok(0);
        }

        self.schedule_referenced_ingress_pool_networks().await
    }

    /// Recompute ingress-pool network demand when the replicated pool store changes.
    async fn reconcile_ingress_pool_store_change(&self) -> Result<usize> {
        let current_generation = self.inner.ingress_pools.change_clock();
        let changed = {
            let mut guard = self.inner.ingress_pool_generation.lock().await;
            if *guard == current_generation {
                false
            } else {
                *guard = current_generation;
                true
            }
        };
        if !changed {
            return Ok(0);
        }

        self.schedule_referenced_ingress_pool_networks().await
    }

    /// Spawn the attachment-forwarding event listener that reacts to workload-network changes.
    fn spawn_forwarding_listener(&self) -> tokio::task::JoinHandle<()> {
        let controller = self.clone();
        tokio::task::spawn_local(async move {
            controller.forwarding_event_loop().await;
        })
    }

    /// Withdraw every public socket before recording which translated ports still need
    /// protection. Both daemon shutdown and the restart harness stop the workers first.
    pub async fn shutdown(&self) -> Result<()> {
        self.inner
            .discovery
            .shutdown()
            .await
            .context("shut down service discovery")?;
        #[cfg(target_os = "linux")]
        self.nodeport_manager()
            .finish_address_recovery(&self.inner.publisher_addresses)
            .await?;
        Ok(())
    }

    /// Queue every persisted network with local demand for one startup reconcile.
    ///
    /// The controller rebuilds local interfaces, discovery listeners, and NodePort publication
    /// from durable replicated state after daemon restart. Enqueuing the known specs explicitly
    /// keeps that recovery path deterministic instead of relying on the slow drift sweep.
    async fn queue_startup_spec_reconcile(&self) -> Result<usize> {
        let local_demand = self.local_network_demand_snapshot().await?;
        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for startup reconcile")?;

        let mut pending = self.inner.pending_specs.lock().await;
        let mut inserted = 0usize;
        for spec in specs {
            if !self.spec_has_active_local_realization_demand(&spec, &local_demand) {
                continue;
            }
            if pending.insert(spec.id) {
                inserted = inserted.saturating_add(1);
            }
        }
        Ok(inserted)
    }

    /// Mark every locally demanded network as `Configuring` during startup recovery.
    ///
    /// Peer readiness is durable replicated state, so a daemon restart can otherwise leave a
    /// stale local `Ready` row visible to the rest of the cluster until reconciliation runs. That
    /// would let discovery keep routing traffic to attachments whose local bridge, BPF, or
    /// runtime-facing network path has not been rebuilt yet.
    async fn mark_startup_networks_configuring(&self) -> Result<usize> {
        let local_demand = self.local_network_demand_snapshot().await?;
        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for startup peer-state demotion")?;

        let mut updated = 0usize;
        for spec in specs {
            if !self.spec_has_active_local_realization_demand(&spec, &local_demand) {
                continue;
            }

            if self.mark_peer_configuring(spec.id).await? {
                updated = updated.saturating_add(1);
            }
        }

        Ok(updated)
    }

    /// Run the event-driven reconciliation loop with a slow drift sweep for external changes.
    async fn run(&self) {
        match self.mark_startup_networks_configuring().await {
            Ok(updated) if updated > 0 => {
                debug!(
                    target: "network",
                    updated,
                    "marked persisted local networks as configuring during startup recovery"
                );
            }
            Ok(_) => {}
            Err(err) => {
                crate::observability::metrics::record_network_reconcile_failure("startup_specs");
                warn!(
                    target: "network",
                    "failed to demote persisted peer readiness on startup: {err:#}"
                );
            }
        }

        match self.queue_startup_spec_reconcile().await {
            Ok(queued) if queued > 0 => {
                debug!(
                    target: "network",
                    queued,
                    "queued persisted network specs for startup reconcile"
                );
            }
            Ok(_) => {}
            Err(err) => {
                crate::observability::metrics::record_network_reconcile_failure("wireguard");
                warn!(
                    target: "network",
                    "failed to queue persisted network specs on startup: {err:#}"
                );
            }
        }

        if let Err(err) = self.reconcile_pending_forwarding().await {
            crate::observability::metrics::record_network_reconcile_failure("startup_forwarding");
            warn!(
                target: "network",
                "pending forwarding reconcile failed on startup: {err:#}"
            );
        }
        if let Err(err) = self.reconcile_pending_specs().await {
            crate::observability::metrics::record_network_reconcile_failure(
                "startup_pending_specs",
            );
            warn!(
                target: "network",
                "pending spec reconcile failed on startup: {err:#}"
            );
        }

        let mut interval = tokio::time::interval(self.inner.reconcile_drift_interval);
        let mut attachment_refresh = tokio::time::interval(self.inner.attachment_refresh_interval);
        loop {
            tokio::select! {
                _ = interval.tick() => {
                    if let Err(err) = self.reconcile_once().await {
                        crate::observability::metrics::record_network_reconcile_failure("drift");
                        warn!(target: "network", "network reconciliation failed: {err:#}");
                    }
                }
                _ = attachment_refresh.tick() => {
                    if let Err(error) = self.reconcile_snat_conflicts().await {
                        warn!(target: "network", "could not reconcile NodePort address histories: {error:#}");
                    }
                    match self.reconcile_ingress_pool_store_change().await {
                        Ok(_) => {}
                        Err(err) => {
                            crate::observability::metrics::record_network_reconcile_failure("ingress_pool_refresh");
                            warn!(
                                target: "network",
                                "ingress-pool network demand refresh failed: {err:#}"
                            );
                        }
                    }
                    if let Err(err) = self.reconcile_pending_specs().await {
                        crate::observability::metrics::record_network_reconcile_failure("ingress_pool_refresh_pending_specs");
                        warn!(
                            target: "network",
                            "pending spec reconcile after ingress-pool refresh failed: {err:#}"
                        );
                    }
                    match self.queue_missing_local_demand_networks().await {
                        Ok(queued) if queued > 0 => {
                            if let Err(err) = self.reconcile_pending_specs().await {
                                crate::observability::metrics::record_network_reconcile_failure("missing_demand_pending_specs");
                                warn!(
                                    target: "network",
                                    "pending spec reconcile after missing local demand failed: {err:#}"
                                );
                            }
                        }
                        Ok(_) => {}
                        Err(err) => {
                            crate::observability::metrics::record_network_reconcile_failure("missing_demand_refresh");
                            warn!(
                                target: "network",
                                "missing local demand refresh failed: {err:#}"
                            );
                        }
                    }
                    if let Err(err) = self.release_idle_active_networks().await {
                        crate::observability::metrics::record_network_reconcile_failure("idle_active_release");
                        warn!(
                            target: "network",
                            "idle active network release failed: {err:#}"
                        );
                    }
                    if let Err(err) = self.refresh_forwarding_from_attachments().await {
                        crate::observability::metrics::record_network_reconcile_failure("attachment_refresh");
                        warn!(
                            target: "network",
                            "attachment forwarding refresh failed: {err:#}"
                        );
                    }
                }
                _ = self.inner.ingress_pool_change_notify.notified() => {
                    if let Err(err) = self.reconcile_synced_network_demand().await {
                        crate::observability::metrics::record_network_reconcile_failure("ingress_pool_change");
                        warn!(
                            target: "network",
                            "network demand reconcile after ingress-pool change failed: {err:#}"
                        );
                    }
                }
                _ = async {
                    if let Some(notify) = self.inner.attachment_sync_notify.as_ref() {
                        notify.notified().await;
                    } else {
                        future::pending::<()>().await;
                    }
                } => {
                    // Anti-entropy can apply remote attachment rows long before the periodic
                    // attachment refresh would notice them. Refresh forwarding immediately so
                    // first traffic to those newly replicated backends does not wait on the
                    // slow poll cadence.
                    if let Err(err) = self.release_idle_active_networks().await {
                        crate::observability::metrics::record_network_reconcile_failure("attachment_sync_idle_release");
                        warn!(
                            target: "network",
                            "idle active network release after attachment sync failed: {err:#}"
                        );
                    }
                    if let Err(err) = self.refresh_forwarding_from_attachments().await {
                        crate::observability::metrics::record_network_reconcile_failure("attachment_sync");
                        warn!(
                            target: "network",
                            "attachment forwarding refresh after sync failed: {err:#}"
                        );
                    }
                }
                _ = async {
                    if let Some(notify) = self.inner.network_demand_sync_notify.as_ref() {
                        notify.notified().await;
                    } else {
                        future::pending::<()>().await;
                    }
                } => {
                    // Service, ingress-pool, and peer deltas change derived demand for lazy
                    // network realization. Recompute from local replicated state immediately
                    // instead of waiting for the drift loop to notice the new desired set.
                    if let Err(err) = self.reconcile_synced_network_demand().await {
                        crate::observability::metrics::record_network_reconcile_failure("network_demand_sync");
                        warn!(
                            target: "network",
                            "network demand reconcile after sync failed: {err:#}"
                        );
                    }
                }
                _ = self.inner.wake.notified() => {
                    if let Err(err) = self.reconcile_pending_forwarding().await {
                        crate::observability::metrics::record_network_reconcile_failure("pending_forwarding");
                        warn!(
                            target: "network",
                            "pending forwarding reconcile failed: {err:#}"
                        );
                    }
                    if let Err(err) = self.reconcile_local_ingress_pool_input_change().await {
                        crate::observability::metrics::record_network_reconcile_failure("pending_ingress_pool_inputs");
                        warn!(
                            target: "network",
                            "pending ingress-pool network demand reconcile failed: {err:#}"
                        );
                    }
                    if let Err(err) = self.reconcile_pending_specs().await {
                        crate::observability::metrics::record_network_reconcile_failure("pending_specs");
                        warn!(target: "network", "pending spec reconcile failed: {err:#}");
                    }
                }
            }
        }
    }

    /// Reconcile forwarding state for networks queued by attachment or peer-state changes.
    async fn reconcile_pending_forwarding(&self) -> Result<()> {
        let pending: Vec<Uuid> = {
            let mut guard = self.inner.pending_forwarding.lock().await;
            guard.drain().collect()
        };
        if pending.is_empty() {
            return Ok(());
        }

        let _ = self.reconcile_wireguard_underlay().await?;
        let ingress_demand = self.ingress_pool_network_demand_snapshot()?;

        for network_id in pending {
            let lock = self.realization_lock(network_id).await;
            let _guard = lock.lock().await;
            let Some(spec) = self.inner.registry.get_spec(network_id)? else {
                continue;
            };
            if !self
                .has_current_realization_demand(&spec, &ingress_demand)
                .await?
            {
                continue;
            }

            if let Err(err) = self.reconcile_network(spec).await {
                self.record_reconcile_failure(network_id, "event-triggered", err)
                    .await?;
            }
        }

        Ok(())
    }

    /// Reconcile network specs that were explicitly queued by config, gossip, or startup.
    async fn reconcile_pending_specs(&self) -> Result<()> {
        let queued: Vec<Uuid> = {
            let mut guard = self.inner.pending_specs.lock().await;
            guard.drain().collect()
        };
        if queued.is_empty() {
            return Ok(());
        }

        let local_demand = self.local_network_demand_snapshot().await?;
        let mut queued_specs = Vec::new();
        for network_id in &queued {
            match self.inner.registry.get_spec(*network_id) {
                Ok(Some(spec)) => queued_specs.push(spec),
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        target: "network",
                        network = %network_id,
                        "failed to load spec for immediate reconcile: {err:#}"
                    );
                }
            }
        }
        self.mark_vxlan_scope_participation(&queued_specs, &local_demand)
            .await?;
        let _ = self.reconcile_wireguard_underlay().await?;

        let ingress_demand = self.ingress_pool_network_demand_snapshot()?;
        for network_id in queued {
            self.reconcile_queued_network(network_id, &ingress_demand, "immediate")
                .await?;
        }

        Ok(())
    }

    /// Re-read the spec and local demand under the same lock used by workload admission.
    /// The queued work may have outlived a workload start, removal, or spec update.
    async fn reconcile_queued_network(
        &self,
        network_id: Uuid,
        ingress_demand: &HashSet<Uuid>,
        phase: &'static str,
    ) -> Result<()> {
        let lock = self.realization_lock(network_id).await;
        let _guard = lock.lock().await;
        let Some(spec) = self.inner.registry.get_spec(network_id)? else {
            return Ok(());
        };

        if spec.is_deleted() {
            if let Err(err) = self.teardown_deleted_network(&spec).await {
                warn!(target: "network", network = %network_id, phase, "network deletion teardown failed: {err:#}");
            }
            return Ok(());
        }

        if !self
            .has_current_realization_demand(&spec, ingress_demand)
            .await?
        {
            if let Err(err) = self.teardown_local_network_realization(network_id).await {
                warn!(target: "network", network = %network_id, phase, "network teardown after local demand removal failed: {err:#}");
            }
            return Ok(());
        }

        if let Err(err) = self.reconcile_network(spec).await {
            self.record_reconcile_failure(network_id, phase, err)
                .await?;
        }

        Ok(())
    }

    /// Read current workload demand after waiting for the network lock.
    /// One ingress pool snapshot can be shared across the networks in a reconcile pass.
    async fn has_current_realization_demand(
        &self,
        spec: &NetworkSpecValue,
        ingress_demand: &HashSet<Uuid>,
    ) -> Result<bool> {
        if spec.is_deleted() || !self.local_node_is_active_cluster_member() {
            return Ok(false);
        }
        if spec.realizes_on_all_nodes() || ingress_demand.contains(&spec.id) {
            return Ok(true);
        }

        self.has_current_local_workload_demand(spec.id).await
    }

    /// Refresh remote forwarding when the attachment store root changes through anti-entropy.
    async fn refresh_forwarding_from_attachments(&self) -> Result<()> {
        let root = self
            .inner
            .registry
            .attachments_root_hex()
            .await
            .context("load attachment root hash")?;

        let mut guard = self.inner.attachments_root.lock().await;
        if guard.as_deref() == Some(root.as_str()) {
            return Ok(());
        }
        *guard = Some(root);
        drop(guard);

        if self.reconcile_wireguard_underlay().await? {
            debug!(
                target: "network",
                "wireguard underlay changed during attachment refresh; scheduling full network reconcile"
            );
            self.schedule_active_network_reconcile().await?;
            return Ok(());
        }

        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specs for attachment forwarding refresh")?;
        let ingress_demand = self.ingress_pool_network_demand_snapshot()?;

        for observed in specs {
            let lock = self.realization_lock(observed.id).await;
            let _guard = lock.lock().await;
            let Some(mut spec) = self.inner.registry.get_spec(observed.id)? else {
                continue;
            };
            if !self
                .has_current_realization_demand(&spec, &ingress_demand)
                .await?
            {
                continue;
            }

            if !self.reconcile_snat_domain(&spec).await? {
                continue;
            }

            let (mut plan, _) = self.prepare_plan(&mut spec).await?;
            if let Some(bound) = self.inner.discovery.local_resolver_address(spec.id).await
                && Some(bound) != plan.resolver_ip
            {
                if let Err(error) = self.reconcile_network(spec).await {
                    warn!(target: "network", network = %plan.network_id, "failed to move the local resolver: {error:#}");
                }
                continue;
            }
            if spec.driver.supports_remote_forwarding() {
                self.apply_wireguard_overrides(&mut plan).await?;
                if self.require_wireguard_ready(&spec).await.is_err() {
                    continue;
                }

                self.inner
                    .provisioner
                    .apply_plan_underlay_constraints(&mut plan)
                    .await?;
                if let Err(err) = self.reconcile_remote_forwarding(&plan).await {
                    warn!(
                        target: "network",
                        network = %plan.network_id,
                        "attachment-triggered forwarding reconcile failed: {err:#}"
                    );
                }
                self.refresh_publication(plan.network_id).await;
            } else {
                self.clear_forwarding_caches(plan.network_id).await;
                self.refresh_publication(plan.network_id).await;
            }
        }

        Ok(())
    }

    /// Consume workload attachment events and queue the affected network for forwarding reconcile.
    async fn forwarding_event_loop(&self) {
        let receiver = {
            let mut guard = self.inner.forwarding_events.lock().await;
            guard.take()
        };

        let Some(mut receiver) = receiver else {
            return;
        };

        while let Some(event) = receiver.recv().await {
            match event {
                ForwardingEvent::AttachmentReady { network_id } => {
                    // Mark the network for a targeted reconcile so remote FDB entries
                    // are refreshed immediately after the attachment finished configuring.
                    self.schedule_forwarding_refresh(network_id).await;
                    // Discovery-derived VIP and NodePort publication depend on attachment
                    // readiness as well as the publication bit. Refresh immediately so a service
                    // whose publication intent arrived before the attachment became Ready does not
                    // wait for the periodic discovery tick before exposing the backend.
                    self.refresh_publication(network_id).await;
                }
                ForwardingEvent::TrafficPublicationChanged { network_id } => {
                    // Attachment withdrawal changes remote FDB desired state too. Schedule the
                    // same targeted reconcile used for attachment readiness, then refresh the
                    // discovery-derived publication view.
                    self.schedule_forwarding_refresh(network_id).await;
                    // Refresh discovery-derived VIP and NodePort publication immediately after a
                    // service attachment becomes publishable or is withdrawn, so backend
                    // eligibility and operator-facing public endpoint status do not wait for the
                    // background discovery tick.
                    self.refresh_publication(network_id).await;
                }
            }
        }
    }

    /// Queue a targeted remote-forwarding reconcile for one network.
    async fn schedule_forwarding_refresh(&self, network_id: Uuid) {
        let mut guard = self.inner.pending_forwarding.lock().await;
        let inserted = guard.insert(network_id);
        drop(guard);
        if inserted {
            self.inner.wake.notify_one();
        }
    }

    /// Run one full drift reconcile across all known network specs and stale active networks.
    async fn reconcile_once(&self) -> Result<()> {
        let specs = self
            .inner
            .registry
            .list_specs()
            .context("list network specifications")?;
        let local_demand = self.local_network_demand_snapshot().await?;
        self.mark_vxlan_scope_participation(&specs, &local_demand)
            .await?;
        let _ = self.reconcile_wireguard_underlay().await?;

        let networks_with_links = match self
            .inner
            .provisioner
            .cleanup_orphaned_network_links(&self.inner.registry)
            .await
        {
            Ok(networks) => networks,
            Err(err) => {
                warn!(target: "network", "failed to clean orphaned kernel network interfaces: {err:#}");
                HashSet::new()
            }
        };
        let active = self.inner.active_networks.lock().await.clone();
        let ingress_demand = self.ingress_pool_network_demand_snapshot()?;
        for spec in specs {
            let network_id = spec.id;
            let needs_reconcile = spec.is_deleted()
                || networks_with_links.contains(&network_id)
                || active.contains(&network_id)
                || self.spec_has_active_local_realization_demand(&spec, &local_demand);
            if needs_reconcile {
                self.reconcile_queued_network(network_id, &ingress_demand, "periodic")
                    .await?;
            }
        }

        self.teardown_removed_networks(&active).await?;
        Ok(())
    }

    /// Reconcile the local links, BPF programs, and forwarding with the network lock held.
    /// If the stored spec changed during planning, retry with the new spec before touching links.
    async fn reconcile_network(&self, mut spec: NetworkSpecValue) -> Result<()> {
        if self.inner.registry.get_spec(spec.id)?.as_ref() != Some(&spec) {
            self.schedule_spec_change(spec.id).await;
            return Ok(());
        }

        if !self.reconcile_snat_domain(&spec).await? {
            return Ok(());
        }

        // Resolving the underlay can yield while a spec update or deletion arrives.
        let observed = spec.clone();
        let (mut plan, spec_changed) = self.prepare_plan(&mut spec).await?;
        if spec.driver.requires_wireguard_underlay() {
            self.apply_wireguard_overrides(&mut plan).await?;
            self.inner
                .provisioner
                .apply_plan_underlay_constraints(&mut plan)
                .await?;
        }

        if spec_changed {
            let view = self.inner.cluster_registry.cluster_view().active_view();
            let Some(saved) = self
                .inner
                .registry
                .update_spec_if_current(&observed, spec)
                .await
                .context("persist network spec update")?
            else {
                self.schedule_spec_change(plan.network_id).await;
                return Ok(());
            };

            spec = saved;
            self.send_event(view, NetworkEvent::Upsert(spec.clone()))
                .await;
        } else if self.inner.registry.get_spec(plan.network_id)?.as_ref() != Some(&observed) {
            self.schedule_spec_change(plan.network_id).await;
            return Ok(());
        }

        let interface_ctx = self.build_interface_context(&plan)?;
        let mut retried_after_bpf_conflict = false;
        loop {
            debug!(
                target: "network",
                network_id = %plan.network_id,
                node_id = %self.inner.node_id,
                node = %self.inner.node_name,
                vxlan = %plan.vxlan_name,
                bridge = %plan.bridge_name,
                driver = ?plan.driver,
                vni = plan.vni,
                mtu = plan.mtu,
                "ensuring network resources"
            );
            self.inner
                .provisioner
                .ensure_network(&plan)
                .await
                .with_context(|| format!("ensure network {}", plan.network_id))?;
            if plan.uses_vxlan() {
                self.observe_vxlan_ifindex(&plan).await;
            }
            debug!(
                target: "network",
                network_id = %plan.network_id,
                vxlan = %plan.vxlan_name,
                bridge = %plan.bridge_name,
                driver = ?plan.driver,
                "network resources ensured"
            );

            if self
                .inner
                .bpf
                .requires_reload(&spec, &interface_ctx)
                .await
                .context("determine whether bpf reconcile requires local reload")?
            {
                self.prepare_for_dataplane_rebuild(plan.network_id).await?;
            }

            match self.inner.bpf.ensure_network(&spec, &interface_ctx).await {
                Ok(()) => break,
                Err(err) => {
                    if retried_after_bpf_conflict || !Self::is_bpf_link_conflict(&err) {
                        return Err(err.context(format!(
                            "ensure bpf programs for network {}",
                            plan.network_id
                        )));
                    }

                    retried_after_bpf_conflict = true;
                    self.prepare_for_dataplane_rebuild(plan.network_id).await?;
                    warn!(
                        target: "network",
                        network = %plan.network_id,
                        bridge = %plan.bridge_name,
                        vxlan = %plan.vxlan_name,
                        "stale eBPF attachments detected, rebuilding interfaces"
                    );

                    if let Err(teardown_err) = self.inner.bpf.teardown_network(&interface_ctx).await
                    {
                        warn!(
                            target: "network",
                            network = %plan.network_id,
                            "failed to detach bpf programs after conflict: {teardown_err:#}"
                        );
                    }

                    if let Err(teardown_err) = self.inner.provisioner.teardown_network(&plan).await
                    {
                        warn!(
                            target: "network",
                            network = %plan.network_id,
                            "failed to teardown network after bpf conflict: {teardown_err:#}"
                        );
                    }

                    continue;
                }
            }
        }

        self.require_wireguard_ready(&spec).await?;
        if self.inner.provisioner.supports_resolver_bind() {
            self.ensure_service_discovery(&spec, plan.resolver_ip)
                .await?;
            plan.resolver_ip.ok_or_else(|| {
                anyhow!(
                    "network {} has no resolver address for local discovery",
                    plan.network_id
                )
            })?;
            self.inner
                .discovery
                .refresh_network(plan.network_id)
                .await
                .with_context(|| {
                    format!(
                        "refresh service discovery state after startup for network {}",
                        plan.network_id
                    )
                })?;
        } else {
            if let Err(err) = self.inner.discovery.teardown_network(spec.id).await {
                warn!(
                    target: "network",
                    network = %plan.network_id,
                    "failed to clear service discovery while network provisioner is unavailable: {err:#}"
                );
            }
            debug!(
                target: "network",
                network = %plan.network_id,
                "skipping service discovery because resolver addresses cannot be bound without kernel networking"
            );
        }

        if spec.driver.supports_remote_forwarding() {
            #[cfg(target_os = "linux")]
            if let Err(error) = self.prepare_snat_endpoint(&spec, &plan).await {
                warn!(
                    target: "network",
                    network = %spec.id,
                    "SNAT endpoint provisioning failed: {error:#}"
                );

                // An endpoint can survive a daemon restart. Withdraw it if this
                // process could not verify any assignment before using it.
                if self.active_snat_addresses(spec.id).await.is_empty() {
                    crate::network::snat::endpoint::remove(spec.id)?;
                }
            }
            self.reconcile_remote_forwarding(&plan).await?;
        } else {
            self.clear_forwarding_caches(plan.network_id).await;
        }
        self.require_wireguard_ready(&spec).await?;
        #[cfg(target_os = "linux")]
        self.publish_snat_endpoint(spec.id).await;
        self.mark_peer_ready(plan.network_id).await?;
        self.mark_spec_ready_after_reconcile(spec).await?;

        self.refresh_publication(plan.network_id).await;

        let mut active = self.inner.active_networks.lock().await;
        active.insert(plan.network_id);
        Ok(())
    }

    /// Install the private endpoint only for an assignment contained in this
    /// overlay. A provisioning failure leaves ordinary overlay traffic usable.
    #[cfg(target_os = "linux")]
    async fn prepare_snat_endpoint(
        &self,
        spec: &NetworkSpecValue,
        plan: &NetworkPlan,
    ) -> Result<()> {
        let settings = config::global_config().network.nodeport;
        if !self.inner.provisioner.supports_resolver_bind() {
            return Ok(());
        }
        if !settings.enabled
            || self
                .inner
                .registry
                .snat
                .departing(&self.inner.cluster_registry)?
        {
            return self.remove_snat_endpoint(spec.id).await;
        }
        if self.active_snat_addresses(spec.id).await.is_empty()
            && !self.nodeport_manager().awaiting_source(spec.id).await
        {
            return self.remove_snat_endpoint(spec.id).await;
        }

        let local = self.inner.node_id;
        let ownership = &self.inner.registry.snat;
        let Some(assignment) = ownership.assignment(local, spec).await? else {
            return self.remove_snat_endpoint(spec.id).await;
        };

        assignment.validate_for(local, &spec.snat_source_cidrs)?;
        let prefix = plan
            .subnet_prefix
            .context("SNAT endpoint requires an overlay prefix")?;
        let publisher = &self.inner.publisher_addresses;
        publisher.recover().await?;

        let port = crate::network::snat::bridge_interface(spec.id);
        let current_interface = crate::network::addressing::interface_index(&port)?;
        let previous_interface = self
            .inner
            .selected_snat_addresses
            .lock()
            .await
            .get(&spec.id)
            .and_then(|endpoint| endpoint.interface);

        // Translated ports belong to the old interface index. Withdraw its sockets
        // before deciding which addresses are safe to reuse on a replacement.
        if previous_interface.is_some() && previous_interface != current_interface {
            self.withdraw_snat_addresses(spec.id).await?;
        }

        // A used address can still receive delayed replies. If there is no spare,
        // leave publication pending instead of rebuilding a link on every retry.
        let Some(addresses) = self.select_snat_addresses(spec, assignment, 1).await? else {
            return crate::network::snat::endpoint::remove(spec.id);
        };

        let interface = crate::network::snat::endpoint::prepare_link(
            spec.id,
            current_interface,
            crate::network::snat::endpoint_mac(spec.id, local),
            &plan.bridge_name,
            plan.mtu,
            plan.resolver_ip.is_some_and(|ip| ip.is_ipv6()),
        )
        .await?;
        crate::network::snat::endpoint::add_addresses(spec.id, &addresses, prefix).await?;

        self.inner
            .selected_snat_addresses
            .lock()
            .await
            .get_mut(&spec.id)
            .context("missing NodePort source address selection")?
            .interface = Some(interface);

        self.inner
            .snat_addresses
            .lock()
            .await
            .insert(spec.id, addresses);
        Ok(())
    }

    /// Select addresses for the private link, requesting another grant if needed.
    /// Return None while all addresses are in use or reserved for delayed replies.
    #[cfg(target_os = "linux")]
    async fn select_snat_addresses(
        &self,
        spec: &NetworkSpecValue,
        mut assignment: SnatAssignment,
        needed: usize,
    ) -> Result<Option<Vec<IpAddr>>> {
        loop {
            let mut selected = self.inner.selected_snat_addresses.lock().await;
            let endpoint = selected.entry(spec.id).or_default();
            let publisher = &self.inner.publisher_addresses;
            endpoint.accept(publisher, &assignment)?;

            if endpoint.addresses.len() >= needed
                || endpoint.add_address(publisher, &assignment, &spec.subnet_cidr)?
            {
                return Ok(Some(endpoint.addresses.clone()));
            }

            drop(selected);
            let Some(next) = self
                .request_snat_address(spec, assignment.revision + 1)
                .await?
            else {
                return Ok(None);
            };

            assignment = next;
        }
    }

    /// Return the committed assignment when a publisher can supply another address.
    /// Linux and eBPF must only use addresses from a verified grant.
    #[cfg(target_os = "linux")]
    async fn request_snat_address(
        &self,
        spec: &NetworkSpecValue,
        ordinal: u64,
    ) -> Result<Option<SnatAssignment>> {
        let local = self.inner.node_id;
        let ownership = &self.inner.registry.snat;
        if ownership
            .acquire_source(&self.inner.cluster_registry, spec, ordinal)
            .await?
            .is_none()
        {
            return Ok(None);
        }

        let assignment = ownership
            .assignment(local, spec)
            .await?
            .context("missing committed source address")?;
        anyhow::ensure!(
            assignment.revision >= ordinal,
            "waiting for NodePort address grants to converge on network {}",
            spec.id
        );
        assignment.validate_for(local, &spec.snat_source_cidrs)?;

        Ok(Some(assignment))
    }

    /// Reclaim expired ports without waiting for a discovery refresh. The
    /// pause between batches lets discovery take the manager lock when needed.
    #[cfg(target_os = "linux")]
    async fn run_nodeport_cleanup(&self) {
        let nodeport = self.nodeport_manager();
        loop {
            let delay = match nodeport.reap_flows().await {
                Ok(delay) => delay,
                Err(error) => {
                    warn!(target: "network", "could not reclaim NodePort ports: {error:#}");
                    Duration::from_secs(1)
                }
            };
            sleep(delay).await;
        }
    }

    /// Check for growth independently of discovery and forwarding refreshes.
    #[cfg(target_os = "linux")]
    async fn run_snat_growth(&self) {
        let nodeport = self.nodeport_manager();
        let mut failures = HashMap::<Uuid, (std::time::Instant, String)>::new();
        let mut interval = tokio::time::interval(crate::network::nodeport::SNAT_PRESSURE_INTERVAL);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            interval.tick().await;
            let networks = match nodeport.source_growth_requests().await {
                Ok(networks) => networks,
                Err(error) => {
                    warn!(target: "network", "could not measure NodePort port pressure: {error:#}");
                    continue;
                }
            };
            failures.retain(|network, _| networks.contains_key(network));
            for (network, needed) in networks {
                if failures
                    .get(&network)
                    .is_some_and(|(next, _)| std::time::Instant::now() < *next)
                {
                    continue;
                }

                match self.grow_snat_endpoint(network, needed).await {
                    Ok(()) => {
                        failures.remove(&network);
                    }
                    Err(error) => {
                        let message = format!("{error:#}");
                        if failures
                            .get(&network)
                            .is_none_or(|(_, previous)| previous != &message)
                        {
                            warn!(target: "network", %network, "could not add a NodePort source address: {message}");
                        }
                        let retry =
                            std::time::Instant::now() + self.inner.attachment_refresh_interval;
                        failures.insert(network, (retry, message));
                    }
                }
            }
        }
    }

    /// Extend a published endpoint under the same lock used for its repair and
    /// removal. The private link must be able to receive replies before the
    /// address becomes available to opening flows.
    #[cfg(target_os = "linux")]
    async fn grow_snat_endpoint(&self, network: Uuid, needed: usize) -> Result<()> {
        let lock = self.realization_lock(network).await;
        let _guard = lock.lock().await;
        let current = self.active_snat_addresses(network).await;

        // Reconciliation may have satisfied the request while this worker waited for the lock.
        if current.len() >= needed {
            return Ok(());
        }
        if current.is_empty() && !self.nodeport_manager().awaiting_source(network).await {
            return Ok(());
        }

        let Some(spec) = self
            .inner
            .registry
            .get_spec(network)?
            .filter(|spec| !spec.is_deleted())
        else {
            return Ok(());
        };

        let local = self.inner.node_id;
        let ownership = &self.inner.registry.snat;
        let assignment = ownership.assignment(local, &spec).await?;

        // Report unsuccessful growth so the worker backs off between requests.
        const NO_CAPACITY: &str = "no reachable publisher has a free NodePort source address";
        if current.is_empty() {
            if assignment.is_none() {
                self.request_snat_address(&spec, 1)
                    .await?
                    .context(NO_CAPACITY)?;
            }

            return self.reconcile_network(spec).await;
        }

        let assignment =
            assignment.context("published NodePort source address has no committed grant")?;
        let prefix = parse_overlay_cidr(&spec.subnet_cidr)?.prefix;
        let started = std::time::Instant::now();
        let addresses = self
            .select_snat_addresses(&spec, assignment, needed)
            .await?
            .context(NO_CAPACITY)?;

        crate::network::snat::endpoint::add_addresses(network, &addresses[current.len()..], prefix)
            .await?;
        let endpoint = crate::network::nodeport::SourceEndpoint {
            publisher: self.inner.publisher_addresses.clone(),
            mac: crate::network::snat::endpoint_mac(network, self.inner.node_id),
            addresses: addresses.clone(),
        };
        self.nodeport_manager()
            .publish_source_growth(network, endpoint, started)
            .await?;
        self.inner
            .snat_addresses
            .lock()
            .await
            .insert(network, addresses);
        Ok(())
    }

    /// Expose the prepared endpoint to NodePort once overlay forwarding is ready.
    #[cfg(target_os = "linux")]
    async fn publish_snat_endpoint(&self, network_id: Uuid) {
        let addresses = self.active_snat_addresses(network_id).await;
        let endpoint = (!addresses.is_empty()).then(|| crate::network::nodeport::SourceEndpoint {
            publisher: self.inner.publisher_addresses.clone(),
            mac: crate::network::snat::endpoint_mac(network_id, self.inner.node_id),
            addresses,
        });
        self.nodeport_manager()
            .set_source_endpoint(network_id, endpoint)
            .await;
    }

    /// Stop new translations before recording that addresses can begin to drain.
    #[cfg(target_os = "linux")]
    async fn withdraw_snat_addresses(&self, network: Uuid) -> Result<()> {
        let nodeport = self.nodeport_manager();
        nodeport.set_source_endpoint(network, None).await;
        if !self.active_snat_addresses(network).await.is_empty() {
            nodeport
                .sync_ports(network, &[], &self.inner.service_registry)
                .await?;
            self.inner.publisher_addresses.withdraw(network).await?;
        }
        self.forget_snat_addresses(network).await;
        Ok(())
    }

    /// Drop the local endpoint selection after its published addresses have been withdrawn.
    #[cfg(target_os = "linux")]
    async fn forget_snat_addresses(&self, network: Uuid) {
        self.inner
            .selected_snat_addresses
            .lock()
            .await
            .remove(&network);
        self.inner.snat_addresses.lock().await.remove(&network);
    }

    /// Remove the private endpoint when this node stops realizing the overlay.
    async fn remove_snat_endpoint(&self, network_id: Uuid) -> Result<()> {
        #[cfg(target_os = "linux")]
        {
            self.withdraw_snat_addresses(network_id).await?;
            crate::network::snat::endpoint::remove(network_id)?;
        }
        #[cfg(not(target_os = "linux"))]
        self.inner.snat_addresses.lock().await.remove(&network_id);
        Ok(())
    }

    /// Start or rebuild the per-network discovery listener with a short local retry window.
    ///
    /// Immediately after the controller creates or repairs the host-access interface, the kernel
    /// can briefly report the resolver address as not yet bindable. Retrying here keeps restart
    /// recovery on the fast path instead of waiting for the slow drift sweep to retry discovery a
    /// full minute later.
    async fn ensure_service_discovery(
        &self,
        spec: &NetworkSpecValue,
        resolver_ip: Option<IpAddr>,
    ) -> Result<()> {
        let mut last_error = None;
        for attempt in 0..DISCOVERY_RETRY_ATTEMPTS {
            match self.inner.discovery.ensure_network(spec, resolver_ip).await {
                Ok(()) => return Ok(()),
                Err(err) => {
                    last_error = Some(err);
                    if attempt + 1 < DISCOVERY_RETRY_ATTEMPTS {
                        tokio::time::sleep(DISCOVERY_RETRY_INTERVAL).await;
                    }
                }
            }
        }

        Err(last_error.unwrap_or_else(|| anyhow!("discovery retry loop did not run")))
    }

    /// Build the current bridge-port attachment context for one network.
    ///
    /// Bridge tc programs must be attached to every local bridge-facing port that can carry
    /// service-VIP traffic: the VXLAN device, the host-access peer, and any local `mnth-*`
    /// task-attachment veths currently present for the network.
    fn build_interface_context(&self, plan: &NetworkPlan) -> Result<NetworkInterfaceContext> {
        let attachment_ifnames = self
            .inner
            .registry
            .list_attachments(Some(plan.network_id))?
            .into_iter()
            .map(|attachment| host_iface_name(attachment.id));

        Ok(NetworkInterfaceContext::from(plan).with_attachment_host_ifnames(attachment_ifnames))
    }

    /// Tear down this node's dataplane state for an idle on-demand network.
    ///
    /// Unlike deleted-network teardown, this leaves the replicated spec, remote peer rows, and
    /// remote attachment rows intact. It only withdraws local discovery, BPF, interfaces,
    /// forwarding caches, active tracking, and this node's peer state.
    async fn teardown_local_network_realization(&self, network_id: Uuid) -> Result<()> {
        let plan = NetworkPlan::from_id(network_id);
        let interface_ctx: NetworkInterfaceContext = (&plan).into();
        let has_active = {
            let active = self.inner.active_networks.lock().await;
            active.contains(&network_id)
        };
        let has_peer = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            .is_some();
        let has_kernel_links = match self.inner.provisioner.network_links_exist(&plan).await {
            Ok(exists) => exists,
            Err(err) => {
                warn!(
                    target: "network",
                    network = %network_id,
                    "failed to inspect idle network kernel links before teardown: {err:#}"
                );
                true
            }
        };
        let has_bpf_state = match self.inner.bpf.network_state_exists(network_id).await {
            Ok(exists) => exists,
            Err(err) => {
                warn!(
                    target: "network",
                    network = %network_id,
                    "failed to inspect idle network bpf state before teardown: {err:#}"
                );
                true
            }
        };

        if !(has_active || has_peer || has_kernel_links || has_bpf_state) {
            return Ok(());
        }

        let _ = self.mark_peer_removing(network_id).await?;
        self.refresh_publication(network_id).await;

        if let Err(err) = self.inner.discovery.teardown_network(network_id).await {
            warn!(
                target: "network",
                network = %network_id,
                "failed to tear down discovery service for idle network: {err:#}"
            );
        }
        if let Err(err) = self.inner.bpf.teardown_network(&interface_ctx).await {
            warn!(
                target: "network",
                network = %network_id,
                "failed to tear down bpf programs for idle network: {err:#}"
            );
        }
        if let Err(err) = self.inner.provisioner.teardown_network(&plan).await {
            warn!(
                target: "network",
                network = %network_id,
                "failed to tear down idle network: {err:#}"
            );
        }

        self.clear_local_network_runtime_state(network_id).await;
        self.remove_snat_endpoint(network_id).await?;
        self.remove_local_peer_state(network_id).await
    }

    /// Clear in-memory controller state owned solely by this node's local realization.
    async fn clear_local_network_runtime_state(&self, network_id: Uuid) {
        self.clear_forwarding_caches(network_id).await;

        {
            let mut guard = self.inner.vxlan_ifindex.lock().await;
            guard.remove(&network_id);
        }

        {
            let mut guard = self.inner.pending_forwarding.lock().await;
            guard.remove(&network_id);
        }

        {
            let mut guard = self.inner.active_networks.lock().await;
            guard.remove(&network_id);
        }
    }

    #[cfg(target_os = "linux")]
    /// Detect stale eBPF link conflicts that can be recovered by rebuilding local dataplane state.
    fn is_bpf_link_conflict(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            if let Some(sys) = cause.downcast_ref::<SyscallError>() {
                return Self::is_stale_bpf_attach_conflict(sys);
            }
            if let Some(ProgramError::SyscallError(sys)) = cause.downcast_ref::<ProgramError>() {
                return Self::is_stale_bpf_attach_conflict(sys);
            }
            false
        })
    }

    #[cfg(target_os = "linux")]
    /// Classify Linux syscall failures that mean a previous BPF attachment is still present.
    fn is_stale_bpf_attach_conflict(sys: &SyscallError) -> bool {
        match sys.io_error.raw_os_error() {
            Some(code) if code == libc::EEXIST => sys.call == "bpf_link_create",
            // Restarted daemons can hit EBUSY while reattaching XDP to interfaces that still
            // carry the previous process' stale hook. Treat that as the same stale-attachment
            // class so reconciliation rebuilds the dataplane instead of leaving the network in
            // error until a manual detach happens.
            Some(code) if code == libc::EBUSY => true,
            _ => false,
        }
    }

    #[cfg(not(target_os = "linux"))]
    /// Non-Linux platforms never run eBPF attachment recovery.
    fn is_bpf_link_conflict(_err: &anyhow::Error) -> bool {
        false
    }

    /// Remove local state for active networks whose specs have been pruned.
    /// The network lock prevents teardown from racing a new local realization.
    async fn teardown_removed_networks(&self, active: &HashSet<Uuid>) -> Result<()> {
        for &network_id in active {
            if self.inner.registry.get_spec(network_id)?.is_some() {
                continue;
            }

            let lock = self.realization_lock(network_id).await;
            let _guard = lock.lock().await;
            if self.inner.registry.get_spec(network_id)?.is_some() {
                continue;
            }

            self.teardown_local_network_realization(network_id).await?;
            self.cleanup_network_state(network_id).await?;
        }

        Ok(())
    }

    /// Tear down local runtime and replicated rows for a network whose spec is tombstoned.
    async fn teardown_deleted_network(&self, spec: &NetworkSpecValue) -> Result<()> {
        let plan = NetworkPlan::from_id(spec.id);
        let interface_ctx: NetworkInterfaceContext = (&plan).into();
        let has_active = {
            let active = self.inner.active_networks.lock().await;
            active.contains(&spec.id)
        };

        let has_peers = !self
            .inner
            .registry
            .list_peer_states(Some(spec.id))?
            .is_empty();

        let has_attachments = !self
            .inner
            .registry
            .list_attachments(Some(spec.id))?
            .is_empty();
        let has_kernel_links = match self.inner.provisioner.network_links_exist(&plan).await {
            Ok(exists) => exists,
            Err(err) => {
                warn!(
                    target: "network",
                    network = %spec.id,
                    "failed to inspect deleted network kernel links before teardown: {err:#}"
                );
                true
            }
        };
        let has_bpf_state = match self.inner.bpf.network_state_exists(spec.id).await {
            Ok(exists) => exists,
            Err(err) => {
                warn!(
                    target: "network",
                    network = %spec.id,
                    "failed to inspect deleted network bpf state before teardown: {err:#}"
                );
                true
            }
        };

        let should_teardown =
            has_active || has_peers || has_attachments || has_kernel_links || has_bpf_state;

        if !should_teardown {
            return Ok(());
        }

        // Stop the discovery loop before detaching dataplane state so periodic VIP refreshes
        // cannot race teardown and try to heal maps that are intentionally being removed.
        if let Err(err) = self.inner.discovery.teardown_network(spec.id).await {
            warn!(
                target: "network",
                network = %spec.id,
                "failed to tear down discovery service for deleted network: {err:#}"
            );
        }
        if let Err(err) = self.inner.bpf.teardown_network(&interface_ctx).await {
            warn!(
                target: "network",
                network = %spec.id,
                "failed to tear down bpf programs for deleted network: {err:#}"
            );
        }
        if let Err(err) = self.inner.provisioner.teardown_network(&plan).await {
            warn!(
                target: "network",
                "failed to tear down deleted network {}: {err:#}",
                spec.id
            );
        }

        self.cleanup_network_state(spec.id)
            .await
            .context("cleanup network state for deleted spec")?;

        let mut active = self.inner.active_networks.lock().await;
        active.remove(&spec.id);
        Ok(())
    }

    /// Remove replicated attachment, peer, and in-memory forwarding state for a deleted network.
    async fn cleanup_network_state(&self, network_id: Uuid) -> Result<()> {
        self.remove_snat_endpoint(network_id).await?;
        let view = self.inner.cluster_registry.cluster_view().active_view();
        self.inner
            .registry
            .remove_attachments_for_network(network_id)
            .await
            .context("remove attachments for network")?;

        let peer_states = self
            .inner
            .registry
            .list_peer_states(Some(network_id))
            .context("list peer states for cleanup")?;

        for state in peer_states {
            let _ = self.inner.registry.remove_peer_state(state.id).await;
            self.send_event(view, NetworkEvent::PeerRemove(state.id))
                .await;
        }

        {
            let mut guard = self.inner.remote_fdb.lock().await;
            guard.remove(&network_id);
        }

        {
            let mut guard = self.inner.flood_entries.lock().await;
            guard.remove(&network_id);
        }

        {
            let mut guard = self.inner.vxlan_ifindex.lock().await;
            guard.remove(&network_id);
        }

        Ok(())
    }

    /// Normalize one network spec and derive the local deterministic dataplane plan.
    async fn prepare_plan(&self, spec: &mut NetworkSpecValue) -> Result<(NetworkPlan, bool)> {
        let mut changed = false;

        // Normalize defaults to keep the CRDT state consistent across nodes.
        if spec.driver == NetworkDriver::Vxlan && spec.vni == 0 {
            let computed_vni = compute_deterministic_vni(spec.id);
            spec.vni = computed_vni;
            changed = true;
        } else if spec.driver == NetworkDriver::Bridge && spec.vni != 0 {
            spec.vni = 0;
            changed = true;
        }

        if spec.mtu == 0 {
            spec.mtu = match spec.driver {
                NetworkDriver::Vxlan => DEFAULT_MTU,
                NetworkDriver::Bridge => DEFAULT_BRIDGE_MTU,
            };
            changed = true;
        }

        if spec.driver == NetworkDriver::Vxlan {
            changed |= Self::ensure_default_bpf_programs(&mut spec.bpf_programs);
        } else if !spec.bpf_programs.is_empty() {
            spec.bpf_programs.clear();
            changed = true;
        }
        spec.bpf_programs.sort();

        let effective = self
            .inner
            .registry
            .address_exclusions()
            .effective_spec(spec);
        let resolver_ip = self
            .inner
            .registry
            .addresses
            .resolver(&effective, self.inner.node_id)
            .await
            .context("read or reserve the local resolver address")?;

        let subnet_prefix = match parse_overlay_cidr(&spec.subnet_cidr) {
            Ok(subnet) => Some(subnet.prefix),
            Err(err) => {
                warn!(
                    target: "network",
                    network = %spec.id,
                    subnet = %spec.subnet_cidr,
                    "failed to parse subnet for resolver configuration: {err}"
                );
                None
            }
        };

        let host_access_mac = if resolver_ip.is_some() && subnet_prefix.is_some() {
            Some(host_access_mac(spec.id, self.inner.node_id))
        } else {
            None
        };

        let suffix = managed_interface_suffix(spec.id);
        let plan = NetworkPlan {
            network_id: spec.id,
            driver: spec.driver,
            vxlan_name: format!("mvx-{suffix}"),
            bridge_name: format!("mnt-br-{suffix}"),
            vni: spec.vni,
            mtu: spec.mtu,
            resolver_ip,
            subnet_prefix,
            underlay_iface: None,
            underlay_ip: None,
            host_access_mac,
        };

        Ok((plan, changed))
    }

    /// Choose the local WireGuard tunnel before creating any encrypted VXLAN link.
    /// Peer discovery can finish later because adding peers leaves this device in place.
    async fn apply_wireguard_overrides(&self, plan: &mut NetworkPlan) -> Result<()> {
        if !config::wireguard_enabled() || !self.inner.provisioner.supports_resolver_bind() {
            return Ok(());
        }

        let state = self.inner.wireguard.lock().await;
        let Some(underlay_ip) = state.tunnel_ip else {
            anyhow::bail!(
                "{WIREGUARD_UNDERLAY_NOT_READY_ERROR_PREFIX}: local tunnel address is not configured"
            );
        };

        plan.underlay_iface = Some(state.ifname.clone());
        plan.underlay_ip = Some(underlay_ip);
        plan.mtu = plan.mtu.min(wireguard::MANTISSA_WIREGUARD_VXLAN_MTU);
        Ok(())
    }

    /// Wait for the peers sharing a VXLAN before installing forwarding and advertising Ready.
    async fn require_wireguard_ready(&self, spec: &NetworkSpecValue) -> Result<()> {
        let state = self.inner.wireguard.lock().await;
        if !self.wireguard_gate_allows_local_ready(spec, &state) {
            anyhow::bail!(
                "{WIREGUARD_UNDERLAY_NOT_READY_ERROR_PREFIX}: waiting for the local tunnel and {} scoped peers",
                state.required_peer_count
            );
        }

        Ok(())
    }

    /// Track the current VXLAN interface index for the network and clear forwarding caches when
    /// the interface is recreated.
    ///
    /// Mantissa keeps in-memory maps of remote FDB and flood targets to avoid repeating netlink
    /// work. When the VXLAN device is deleted/recreated (e.g. underlay switch, bpf conflict
    /// recovery), the kernel state is lost and these caches must be invalidated.
    async fn observe_vxlan_ifindex(&self, plan: &NetworkPlan) {
        let current = match self.inner.provisioner.link_index(&plan.vxlan_name).await {
            Ok(index) => index,
            Err(err) => {
                warn!(
                    target: "network",
                    network = %plan.network_id,
                    vxlan = %plan.vxlan_name,
                    "failed to resolve vxlan ifindex; clearing forwarding caches defensively: {err:#}"
                );
                self.clear_forwarding_caches(plan.network_id).await;
                let mut guard = self.inner.vxlan_ifindex.lock().await;
                guard.remove(&plan.network_id);
                return;
            }
        };

        let mut changed = false;
        {
            let mut guard = self.inner.vxlan_ifindex.lock().await;
            let prev = match current {
                Some(index) => guard.insert(plan.network_id, index),
                None => guard.remove(&plan.network_id),
            };

            if let (Some(prev), Some(now)) = (prev, current) {
                changed = prev != now;
            } else if prev.is_some() && current.is_none() {
                changed = true;
            }
        }

        if changed {
            debug!(
                target: "network",
                network = %plan.network_id,
                vxlan = %plan.vxlan_name,
                "vxlan interface changed; clearing forwarding caches"
            );
            self.clear_forwarding_caches(plan.network_id).await;
        }
    }

    /// Remove in-memory remote forwarding caches for the provided network.
    async fn clear_forwarding_caches(&self, network_id: Uuid) {
        {
            let mut guard = self.inner.remote_fdb.lock().await;
            guard.remove(&network_id);
        }
        {
            let mut guard = self.inner.flood_entries.lock().await;
            guard.remove(&network_id);
        }
    }

    /// Guarantee each required dataplane attach point has a declared program.
    fn ensure_default_bpf_programs(programs: &mut Vec<BpfProgramSpec>) -> bool {
        let defaults = default_bpf_programs();
        if defaults.is_empty() {
            return false;
        }

        let original = std::mem::take(programs);
        let merged = merge_default_bpf_programs(defaults, original.clone());
        let changed = original != merged;
        *programs = merged;
        changed
    }

    /// Mark the local peer ready after network, BPF, discovery, and forwarding have converged.
    async fn mark_peer_ready(&self, network_id: Uuid) -> Result<()> {
        let snat_endpoint_ready = !self.active_snat_addresses(network_id).await.is_empty();
        let snat_domain = self.inner.registry.snat.binding(network_id)?;
        if let Some(existing) = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            && existing.state == NetworkPeerState::Ready
            && existing.error.is_none()
            && existing.snat_endpoint_ready == snat_endpoint_ready
            && existing.snat_domain == snat_domain
        {
            return Ok(());
        }

        let mut state = NetworkPeerStateValue::new(
            network_id,
            self.inner.node_id,
            self.inner.node_name.clone(),
            NetworkPeerState::Ready,
            None,
        );
        state.snat_endpoint_ready = snat_endpoint_ready;
        state.snat_domain = snat_domain;
        state.touch();

        let view = self.inner.cluster_registry.cluster_view().active_view();
        self.inner
            .registry
            .upsert_peer_state(state.clone())
            .await
            .context("persist peer state ready")?;

        self.send_event(view, NetworkEvent::PeerUpsert(state)).await;
        Ok(())
    }

    /// Marks the reconciled spec ready only if no later write changed its network settings.
    async fn mark_spec_ready_after_reconcile(&self, mut spec: NetworkSpecValue) -> Result<()> {
        let observed = spec.clone();
        if !Self::promote_spec_status_after_reconcile(&mut spec) {
            return Ok(());
        }

        let view = self.inner.cluster_registry.cluster_view().active_view();
        let Some(saved) = self
            .inner
            .registry
            .update_spec_if_current(&observed, spec)
            .await
            .context("persist network spec ready status")?
        else {
            self.schedule_spec_change(observed.id).await;
            return Ok(());
        };

        self.send_event(view, NetworkEvent::Upsert(saved)).await;
        Ok(())
    }

    /// Return whether a successfully reconciled spec needs a global ready-status write.
    fn promote_spec_status_after_reconcile(spec: &mut NetworkSpecValue) -> bool {
        if !matches!(
            spec.status,
            NetworkStatus::Pending | NetworkStatus::Provisioning
        ) {
            return false;
        }

        spec.set_status(NetworkStatus::Ready);
        true
    }

    /// Persist the local peer as `Configuring` so discovery can withdraw local backends.
    ///
    /// The controller uses this before startup recovery and before destructive dataplane reloads.
    /// Returning `true` means a replicated state change was emitted; `false` means the peer was
    /// already in the desired `Configuring` state without an error payload.
    async fn mark_peer_configuring(&self, network_id: Uuid) -> Result<bool> {
        if let Some(existing) = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            && existing.state == NetworkPeerState::Configuring
            && existing.error.is_none()
        {
            return Ok(false);
        }

        let mut state = NetworkPeerStateValue::new(
            network_id,
            self.inner.node_id,
            self.inner.node_name.clone(),
            NetworkPeerState::Configuring,
            None,
        );
        state.touch();

        let view = self.inner.cluster_registry.cluster_view().active_view();
        self.inner
            .registry
            .upsert_peer_state(state.clone())
            .await
            .context("persist peer state configuring")?;
        self.send_event(view, NetworkEvent::PeerUpsert(state)).await;
        Ok(true)
    }

    /// Record a reconcile failure without turning expected WireGuard convergence into Error.
    ///
    /// A local node waiting for scoped WireGuard peers is still a network participant. Keeping that
    /// state as `Configuring` prevents other peers from removing it from their derived WireGuard
    /// scope and then adding it back on the next retry.
    async fn record_reconcile_failure(
        &self,
        network_id: Uuid,
        phase: &'static str,
        err: anyhow::Error,
    ) -> Result<()> {
        if Self::is_wireguard_underlay_not_ready(&err) {
            debug!(
                target: "network",
                network = %network_id,
                phase,
                "network reconcile waiting for wireguard underlay: {err:#}"
            );
            let _ = self.mark_peer_configuring(network_id).await?;
            return Ok(());
        }

        warn!(
            target: "network",
            network = %network_id,
            phase,
            "network reconcile failed: {err:#}"
        );
        self.update_peer_state_error(network_id, format!("{err:#}"))
            .await
    }

    /// Return whether an error only means the scoped WireGuard underlay is still converging.
    fn is_wireguard_underlay_not_ready(err: &anyhow::Error) -> bool {
        err.chain().any(|cause| {
            cause
                .to_string()
                .starts_with(WIREGUARD_UNDERLAY_NOT_READY_ERROR_PREFIX)
        })
    }

    /// Persist the local peer as `Removing` while local dataplane state is being withdrawn.
    async fn mark_peer_removing(&self, network_id: Uuid) -> Result<bool> {
        if let Some(existing) = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            && existing.state == NetworkPeerState::Removing
            && existing.error.is_none()
        {
            return Ok(false);
        }

        let mut state = NetworkPeerStateValue::new(
            network_id,
            self.inner.node_id,
            self.inner.node_name.clone(),
            NetworkPeerState::Removing,
            None,
        );
        state.touch();

        let view = self.inner.cluster_registry.cluster_view().active_view();
        self.inner
            .registry
            .upsert_peer_state(state.clone())
            .await
            .context("persist peer state removing")?;
        self.send_event(view, NetworkEvent::PeerUpsert(state)).await;
        Ok(true)
    }

    /// Remove this node's peer-state row after local dataplane teardown completes.
    async fn remove_local_peer_state(&self, network_id: Uuid) -> Result<()> {
        let view = self.inner.cluster_registry.cluster_view().active_view();
        let peer_state_id = self
            .inner
            .registry
            .derive_peer_state_id(network_id, self.inner.node_id);
        self.inner
            .registry
            .remove_peer_state(peer_state_id)
            .await
            .context("remove local peer state")?;
        self.send_event(view, NetworkEvent::PeerRemove(peer_state_id))
            .await;
        Ok(())
    }

    /// Withdraw local routability before rebuilding bridge, BPF, or discovery state.
    ///
    /// A destructive dataplane rebuild can temporarily invalidate local VIP and NodePort routing
    /// even while attachment rows still exist. Marking the peer as `Configuring` first makes
    /// discovery stop admitting local backends, and the explicit refresh updates the local
    /// nodeport / VIP view immediately instead of waiting for the next background tick.
    async fn prepare_for_dataplane_rebuild(&self, network_id: Uuid) -> Result<()> {
        let _ = self.mark_peer_configuring(network_id).await?;
        self.refresh_publication(network_id).await;
        Ok(())
    }

    /// Persist a local peer error so scheduling and discovery stop using this network path.
    async fn update_peer_state_error(&self, network_id: Uuid, message: String) -> Result<()> {
        if let Some(existing) = self
            .inner
            .registry
            .get_peer_state(network_id, self.inner.node_id)?
            && existing.state == NetworkPeerState::Error
            && existing.error.as_deref() == Some(message.as_str())
        {
            return Ok(());
        }

        let mut state = NetworkPeerStateValue::new(
            network_id,
            self.inner.node_id,
            self.inner.node_name.clone(),
            NetworkPeerState::Error,
            Some(message.clone()),
        );
        state.touch();

        let view = self.inner.cluster_registry.cluster_view().active_view();
        self.inner
            .registry
            .upsert_peer_state(state.clone())
            .await
            .context("persist peer state error")?;
        self.send_event(view, NetworkEvent::PeerUpsert(state)).await;
        Ok(())
    }

    /// Reconcile VXLAN FDB entries for remote task and host-access MAC forwarding.
    async fn reconcile_remote_forwarding(&self, plan: &NetworkPlan) -> Result<()> {
        if !plan.driver.supports_remote_forwarding() {
            self.clear_forwarding_caches(plan.network_id).await;
            return Ok(());
        }

        let attachments = self
            .inner
            .registry
            .list_attachments(Some(plan.network_id))
            .context("list attachments for forwarding")?;

        let mut desired: HashMap<String, IpAddr> = HashMap::new();
        let mut flood_targets: HashMap<IpAddr, usize> = HashMap::new();
        let mut peer_ip_cache: HashMap<Uuid, Option<IpAddr>> = HashMap::new();

        let local_domain = self.inner.registry.snat.binding(plan.network_id)?;
        let peer_states = self
            .inner
            .registry
            .list_peer_states(Some(plan.network_id))?;
        let admitted: HashSet<_> = peer_states
            .iter()
            .filter(|state| state.is_ready() && state.snat_domain == local_domain)
            .map(|state| state.peer_id)
            .collect();

        for attachment in attachments {
            if attachment.node_id == self.inner.node_id {
                continue;
            }

            // Network attachment rows are replicated independently from topology membership. A
            // stale Ready attachment for an explicitly left node must not become FDB intent.
            if !admitted.contains(&attachment.node_id)
                || !self.peer_is_active_cluster_member(attachment.node_id)
            {
                continue;
            }

            if !matches!(attachment.state, NetworkAttachmentState::Ready) {
                continue;
            }

            let mac = match attachment.mac.as_ref() {
                Some(mac) if !mac.is_empty() => mac.clone(),
                _ => continue,
            };

            let peer_ip = match self
                .peer_ip_for_node_cached(attachment.node_id, &mut peer_ip_cache)
                .await
            {
                Some(ip) => ip,
                None => continue,
            };

            desired.insert(mac, peer_ip);
            *flood_targets.entry(peer_ip).or_insert(0) += 1;
        }

        if plan.host_access_mac.is_some() {
            for state in peer_states {
                if state.peer_id == self.inner.node_id {
                    continue;
                }

                // Host-access MACs are derived from network peer-state rows. Those rows can lag
                // behind topology leave, so filter explicit non-members before programming FDB.
                if !self.peer_is_active_cluster_member(state.peer_id) {
                    continue;
                }

                if !admitted.contains(&state.peer_id) {
                    continue;
                }

                let peer_ip = match self
                    .peer_ip_for_node_cached(state.peer_id, &mut peer_ip_cache)
                    .await
                {
                    Some(ip) => ip,
                    None => continue,
                };

                if state.snat_endpoint_ready {
                    let mac = format_mac(crate::network::snat::endpoint_mac(
                        plan.network_id,
                        state.peer_id,
                    ));
                    desired.entry(mac).or_insert(peer_ip);
                    *flood_targets.entry(peer_ip).or_insert(0) += 1;
                }

                // Add deterministic host-access MACs so return traffic to resolver-originated
                // flows stays unicast instead of flooding across every VXLAN peer.
                let mac = format_mac(host_access_mac(plan.network_id, state.peer_id));
                match desired.get(&mac) {
                    Some(existing) if existing == &peer_ip => continue,
                    Some(existing) => {
                        warn!(
                            target: "network",
                            network = %plan.network_id,
                            mac,
                            existing = %existing,
                            candidate = %peer_ip,
                            "host access mac collides with existing forwarding entry"
                        );
                        continue;
                    }
                    None => {}
                }

                desired.insert(mac, peer_ip);
            }
        }

        // Linux uses the all-zero MAC in VXLAN FDB entries to represent flood targets.
        const FLOOD_MAC: &str = "00:00:00:00:00:00";

        // Reconcile from kernel truth so split/merge churn cannot leave stale FDB entries behind
        // when in-memory caches are dropped (process restart, interface recreation).
        let observed = self
            .inner
            .attachment
            .list_remote_fdb(&plan.vxlan_name)
            .await
            .with_context(|| format!("list remote fdb entries on {}", plan.vxlan_name))?;

        let mut observed_unicast: HashMap<String, IpAddr> = HashMap::new();
        let mut observed_unicast_entries: Vec<(String, IpAddr)> = Vec::new();
        let mut observed_flood: HashSet<IpAddr> = HashSet::new();
        for (mac, dst) in observed {
            if mac == FLOOD_MAC {
                observed_flood.insert(dst);
                continue;
            }
            observed_unicast.insert(mac.clone(), dst);
            observed_unicast_entries.push((mac, dst));
        }

        for (mac, ip) in &desired {
            if observed_unicast.get(mac) == Some(ip) {
                continue;
            }

            let installed = self
                .inner
                .attachment
                .ensure_remote_fdb(&plan.vxlan_name, mac, *ip)
                .await
                .with_context(|| {
                    format!(
                        "ensure remote fdb entry for mac {mac} to {ip} on {}",
                        plan.vxlan_name
                    )
                })?;

            if !installed {
                debug!(
                    target: "network",
                    vxlan = %plan.vxlan_name,
                    mac,
                    dst = %ip,
                    "deferring remote fdb entry; kernel reported unsupported"
                );
            }
        }

        let stale_unicast: Vec<(String, IpAddr)> = observed_unicast_entries
            .into_iter()
            .filter(|(mac, ip)| desired.get(mac) != Some(ip))
            .collect();
        if !stale_unicast.is_empty() {
            debug!(
                target: "network",
                network = %plan.network_id,
                vxlan = %plan.vxlan_name,
                count = stale_unicast.len(),
                "removing stale remote fdb entries"
            );
        }
        for (mac, ip) in stale_unicast {
            if let Err(err) = self
                .inner
                .attachment
                .remove_remote_fdb(&plan.vxlan_name, &mac, ip)
                .await
            {
                warn!(
                    target: "network",
                    "failed to remove stale fdb entry for mac {mac} dst {ip}: {err}"
                );
            }
        }

        for ip in flood_targets.keys() {
            if observed_flood.contains(ip) {
                continue;
            }

            let installed = self
                .inner
                .attachment
                .ensure_flood_entry(&plan.vxlan_name, *ip)
                .await
                .with_context(|| {
                    format!(
                        "ensure broadcast forwarding for {} towards {}",
                        plan.vxlan_name, ip
                    )
                })?;

            if !installed {
                debug!(
                    target: "network",
                    vxlan = %plan.vxlan_name,
                    dst = %ip,
                    "deferring flood entry; kernel reported unsupported"
                );
            }
        }

        let obsolete_flood: Vec<IpAddr> = observed_flood
            .into_iter()
            .filter(|ip| !flood_targets.contains_key(ip))
            .collect();
        if !obsolete_flood.is_empty() {
            debug!(
                target: "network",
                network = %plan.network_id,
                vxlan = %plan.vxlan_name,
                count = obsolete_flood.len(),
                "removing stale vxlan flood entries"
            );
        }
        for ip in obsolete_flood {
            if let Err(err) = self
                .inner
                .attachment
                .remove_flood_entry(&plan.vxlan_name, ip)
                .await
            {
                warn!(
                    target: "network",
                    "failed to remove broadcast forwarding for {} towards {}: {err}",
                    plan.vxlan_name,
                    ip
                );
            }
        }

        {
            let mut guard = self.inner.remote_fdb.lock().await;
            guard.insert(plan.network_id, desired);
        }
        {
            let mut guard = self.inner.flood_entries.lock().await;
            let entry = guard.entry(plan.network_id).or_default();
            entry.clear();
            entry.extend(flood_targets.into_keys());
        }

        Ok(())
    }

    /// Return whether a peer is still an active topology member in the local view.
    fn peer_is_active_cluster_member(&self, peer_id: Uuid) -> bool {
        // Unknown peer metadata is treated as "not fenced" so normal anti-entropy lag does not
        // drop routable backends. An observed inactive/Left row is the hard exclusion.
        self.inner
            .cluster_registry
            .peer_value_unscoped(peer_id)
            .is_none_or(|peer| peer.is_active())
    }

    /// Return whether the local topology row still represents an active cluster member.
    fn local_node_is_active_cluster_member(&self) -> bool {
        // During early startup the self row may not be cached yet; allow startup reconciliation in
        // that case. Once leave writes an inactive self row, network realization must stop.
        self.inner
            .cluster_registry
            .peer_value_unscoped(self.inner.node_id)
            .is_none_or(|peer| peer.is_active())
    }

    /// Resolve and memoize one peer underlay destination during a reconcile pass.
    ///
    /// Reconciliation loops frequently reference the same peer across attachment and host-access
    /// paths; caching avoids repeated registry lookups and address parsing within one pass.
    async fn peer_ip_for_node_cached(
        &self,
        peer_id: Uuid,
        cache: &mut HashMap<Uuid, Option<IpAddr>>,
    ) -> Option<IpAddr> {
        if let Some(cached) = cache.get(&peer_id) {
            return *cached;
        }

        let resolved = self.peer_ip_for_node(peer_id).await;
        cache.insert(peer_id, resolved);
        resolved
    }

    /// Resolve the VXLAN underlay destination address to reach `peer_id`.
    ///
    /// When WireGuard underlay is active, we only route peers inside the scoped WireGuard set to
    /// their deterministic tunnel IPv6 addresses. Any peer outside that set is skipped instead of
    /// falling back to the plaintext address because the local VXLAN device is already pinned to
    /// the WireGuard interface.
    async fn peer_ip_for_node(&self, peer_id: Uuid) -> Option<IpAddr> {
        if peer_id == self.inner.node_id {
            return None;
        }

        if config::wireguard_enabled() {
            if !self
                .inner
                .wireguard
                .lock()
                .await
                .configured_peer_ids
                .contains(&peer_id)
            {
                debug!(
                    target: "network",
                    peer = %peer_id,
                    "peer does not have a local WireGuard route; skipping forwarding entry"
                );
                return None;
            }
            if self
                .inner
                .cluster_registry
                .peer_wireguard(peer_id)
                .is_none()
            {
                warn!(
                    target: "network",
                    peer = %peer_id,
                    "peer is missing WireGuard metadata; skipping forwarding entry"
                );
                return None;
            }
            return Some(IpAddr::V6(mantissa_net::wireguard::wireguard_tunnel_ipv6(
                peer_id,
            )));
        }

        let address = self.inner.cluster_registry.peer_address(peer_id)?;
        match address.parse::<SocketAddr>() {
            Ok(sock) => Some(sock.ip()),
            Err(err) => {
                warn!(
                    target: "network",
                    "failed to parse peer address '{address}' for {peer_id}: {err}"
                );
                None
            }
        }
    }
}

mod plan;
mod platform;
mod snat;
#[cfg(all(test, target_os = "linux"))]
mod tests;

use self::plan::{NetworkPlan, compute_deterministic_vni, format_mac, host_access_mac};
