use crate::cluster::ClusterViewId;
use crate::gossip::Message;
use crate::network::controller::NetworkController;
use crate::network::registry::NetworkRegistry;
use crate::registry::Registry;
use crate::scheduler::placement::{PlacementNode, PlacementPreferenceInventory};
use crate::services::dependencies::{TemplateDependencyStage, build_template_dependency_stages};
use crate::services::ordering::should_accept_service_update;
use crate::services::reconcile::{
    ReplicaReplacement, ServiceReplicaAssignment, compute_change_plan, parse_template_and_replica,
};
use crate::services::registry::ServiceRegistry;
use crate::services::types::{
    PublicIngressPolicy, ServiceDeploymentPolicy, ServiceEvent, ServicePortProtocol,
    ServicePreviousGeneration, ServiceRolloutOrder, ServiceRolloutPhase, ServiceRolloutState,
    ServiceSpecValue, ServiceStatus, ServiceUpdateStrategy, TaskTemplateSpecValue,
    compute_service_id,
};
use crate::task::types::TaskStateFilter;
use crate::volumes::types::{VolumeAccessMode, VolumeDriver};
use crate::volumes::{VolumeAccessError, VolumeRegistry};
use crate::workload::manager::WorkloadManager;
use crate::workload::manager::{
    WorkloadStartRequest, workload_start_error_consumes_service_failure_budget,
    workload_start_error_is_terminal_service_launch, workload_start_error_requires_service_requeue,
    workload_start_retryable_detail,
};
use crate::workload::model::{
    ServiceGenerationProgressRecord, WorkloadPhase, WorkloadSpec, WorkloadVolumeMount,
};
use crate::workload::network_prerequisites::{
    WorkloadNetworkPrerequisites, WorkloadNetworkRequirement,
};
use crate::workload::types::{
    WorkloadAdmissionMode, WorkloadAdmissionPolicy, WorkloadPortBinding, WorkloadPortProtocol,
};
use anyhow::anyhow;
use async_channel::{Receiver, Sender};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use mantissa_health::{HealthMonitor, Status as HealthStatus};
use parking_lot::Mutex as SyncMutex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};
use uuid::Uuid;

mod admission;
mod admission_group;
mod autoscale;
mod deployment;
mod inventory;
mod placement;
#[path = "readiness.rs"]
mod readiness;
#[path = "rollout.rs"]
mod rollout;
mod sharding;
#[path = "slot_reconcile.rs"]
mod slot_reconcile;
mod state;
use crate::services::ownership::{
    ServicePlacementNode, SlotKey, compute_slot_targets_with_placement, select_generation_owner,
};
use autoscale::{AutoscaleLocalSampleStore, AutoscaleSignalStore};
pub(crate) use autoscale::{
    ServiceAutoscaleSignal, ServiceAutoscaleSignalKind, ServiceAutoscaleSignalReason,
};
use inventory::TaskInventory;
use placement::build_eligible_nodes;
use readiness::start_readiness_wait;
use slot_reconcile::SlotRebalancePlan;
use state::{
    node_is_down, should_accept_update, should_drain_local_tasks, should_reconcile_status,
    should_stop_tasks,
};

/// Interval used by the rescheduler loop to evaluate service replica health.
const SERVICE_RESCHEDULE_TICK_SECS: u64 = 2;
/// Maximum interval between unchanged service reconciliation safety sweeps.
const SERVICE_RECONCILE_SAFETY_SWEEP_SECS: u64 = 20;
/// Minimum delay before an absent workload row is treated as a missing replica.
///
/// A service assignment is much smaller than its workload rows and can therefore arrive first
/// after a large view merge. Known terminal tasks and unavailable owners bypass this window; an
/// unknown row waits long enough for ordinary workload anti-entropy instead of spawning a false
/// replacement wave.
const SERVICE_SLOT_MISSING_GRACE_SECS: u64 = 20;
/// Minimum delay before an absent deploying replica row is treated as a real missing slot.
///
/// Large deployments intentionally suppress routine workload gossip and rely on
/// direct assignment plus workload MST sync for visibility. A slot owner may
/// therefore observe the service assignment before it observes the target row.
/// This longer deployment-only window prevents that lag from creating duplicate
/// replacements. Terminal rows and down target nodes bypass this window.
const SERVICE_DEPLOYING_SLOT_VISIBILITY_GRACE_SECS: u64 = 120;
/// Minimum age (in seconds) before a running task is eligible for rebalancing.
const SERVICE_REBALANCE_MIN_AGE_SECS: i64 = 20;
/// Minimum age (in seconds) before an unreferenced healthy task can be stopped.
const SERVICE_EXTRA_TASK_CLEANUP_MIN_AGE_SECS: i64 = 20;
/// Cooldown window between rebalance attempts for the same slot.
const SERVICE_REBALANCE_COOLDOWN_SECS: u64 = 30;
/// Quiet window required before a healthy placement move may mutate shared service state.
const SERVICE_REBALANCE_PLAN_STABILITY_SECS: u64 = 90;
/// Quiet window required before a deploying generation is adopted in a new cluster view.
const SERVICE_GENERATION_VIEW_STABILITY_SECS: u64 = 20;
/// Minimum cooldown after a deploying generation owner hits a retryable launch failure.
const SERVICE_GENERATION_RETRY_COOLDOWN_SECS: u64 = 1;
/// Hard readiness deadline for one start-first service slot handoff.
const SERVICE_SLOT_CUTOVER_TIMEOUT: Duration = Duration::from_secs(30);
/// Minimum delay between exact target-status probes during one service cutover.
const SERVICE_CUTOVER_STATUS_PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// Maximum time one exact target-status probe may delay the normal cutover loop.
const SERVICE_CUTOVER_STATUS_PROBE_TIMEOUT: Duration = Duration::from_secs(1);
/// Maximum time to wait for one rollout task to fully stop before id reuse.
const SERVICE_ROLLOUT_STOP_TIMEOUT_SECS: u64 = 120;
/// Poll interval while waiting on rollout task readiness transitions.
const SERVICE_ROLLOUT_POLL_INTERVAL_MS: u64 = 200;
/// Fast-fail retry budget for untargeted fallback scheduling inside one rollout attempt.
const SERVICE_FALLBACK_SCHEDULING_RETRY_MAX_ATTEMPTS: usize = 1;
/// Runtime timing knobs used by the service controller reconciliation loop.
#[derive(Clone, Copy, Debug)]
pub struct ServiceControllerTiming {
    pub reschedule_tick: Duration,
    pub autoscale_tick: Duration,
    pub rebalance_min_age: ChronoDuration,
    pub cleanup_min_age: ChronoDuration,
    pub rebalance_cooldown: Duration,
    pub rebalance_plan_stability: Duration,
}

impl ServiceControllerTiming {
    /// Returns the production timing profile for service reconciliation.
    pub fn production() -> Self {
        Self::new(
            Duration::from_secs(SERVICE_RESCHEDULE_TICK_SECS),
            ChronoDuration::seconds(SERVICE_REBALANCE_MIN_AGE_SECS),
            Duration::from_secs(SERVICE_REBALANCE_COOLDOWN_SECS),
            Duration::from_secs(SERVICE_REBALANCE_PLAN_STABILITY_SECS),
        )
    }

    /// Builds a timing profile, preserving a non-zero periodic reconciliation tick.
    pub fn new(
        reschedule_tick: Duration,
        rebalance_min_age: ChronoDuration,
        rebalance_cooldown: Duration,
        rebalance_plan_stability: Duration,
    ) -> Self {
        Self {
            reschedule_tick: reschedule_tick.max(Duration::from_millis(1)),
            autoscale_tick: Duration::from_secs(autoscale::AUTOSCALE_LOCAL_SAMPLE_TICK_SECS),
            rebalance_min_age,
            cleanup_min_age: ChronoDuration::seconds(SERVICE_EXTRA_TASK_CLEANUP_MIN_AGE_SECS),
            rebalance_cooldown,
            rebalance_plan_stability,
        }
    }

    /// Returns the timing profile with a custom autoscale sampling and decision tick.
    pub fn with_autoscale_tick(mut self, autoscale_tick: Duration) -> Self {
        self.autoscale_tick = autoscale_tick.max(Duration::from_millis(1));
        self
    }

    /// Returns the timing profile with a custom extra-task cleanup age.
    pub fn with_cleanup_min_age(mut self, cleanup_min_age: ChronoDuration) -> Self {
        self.cleanup_min_age = cleanup_min_age;
        self
    }
}

impl Default for ServiceControllerTiming {
    /// Returns the production service-controller timing profile.
    fn default() -> Self {
        Self::production()
    }
}

/// Local signal used to request an immediate service reconciliation pass.
#[derive(Clone)]
pub struct ServiceReconcileTrigger {
    notify: Arc<Notify>,
    view_change_quiet_period: Duration,
    generation_adoption_after: Arc<SyncMutex<Option<Instant>>>,
    split_pruned_workloads: Arc<SyncMutex<HashSet<Uuid>>>,
    view_revision: watch::Sender<u64>,
}

/// Cancels one local generation execution when its cluster view becomes obsolete.
pub(crate) struct GenerationExecutionGuard {
    view_revision: watch::Receiver<u64>,
    expected_revision: u64,
}

/// Cheap input fingerprint used to skip identical periodic service scans.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ServiceReconcileInputs {
    service_clock: u64,
    workload_clock: u64,
    peer_clock: u64,
    view_revision: u64,
    eligible_nodes: Vec<Uuid>,
}

/// Last full service reconciliation input and the time it was evaluated.
struct ServiceReconcileScan {
    inputs: ServiceReconcileInputs,
    scanned_at: Instant,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ServiceReconcileScanReason {
    ChangedInputs,
    TimerOrRequest,
}

/// Records why a full scan is due so a follow-up request cannot keep making more requests.
fn service_reconcile_scan_due(
    previous: &mut Option<ServiceReconcileScan>,
    inputs: ServiceReconcileInputs,
    now: Instant,
    force: bool,
) -> Option<ServiceReconcileScanReason> {
    let safety_interval = Duration::from_secs(SERVICE_RECONCILE_SAFETY_SWEEP_SECS);
    let reason = match previous.as_ref() {
        None => ServiceReconcileScanReason::ChangedInputs,
        Some(previous) if previous.inputs != inputs => ServiceReconcileScanReason::ChangedInputs,
        Some(previous) if now.saturating_duration_since(previous.scanned_at) >= safety_interval => {
            ServiceReconcileScanReason::TimerOrRequest
        }
        Some(_) if force => ServiceReconcileScanReason::TimerOrRequest,
        Some(_) => return None,
    };

    *previous = Some(ServiceReconcileScan {
        inputs,
        scanned_at: now,
    });
    Some(reason)
}

/// Removes elapsed one-shot deadlines and reports whether at least one became due.
fn consume_elapsed_deadlines<K>(deadlines: &mut HashMap<K, Instant>, now: Instant) -> bool {
    let elapsed = deadlines.values().any(|deadline| now >= *deadline);
    deadlines.retain(|_, deadline| now < *deadline);
    elapsed
}

impl ServiceReconcileTrigger {
    /// Creates an independent local service reconciliation trigger.
    pub fn new() -> Self {
        Self::with_view_change_quiet_period(Duration::from_secs(
            SERVICE_GENERATION_VIEW_STABILITY_SECS,
        ))
    }

    /// Creates a trigger with an explicit quiet window after cluster-view changes.
    pub fn with_view_change_quiet_period(view_change_quiet_period: Duration) -> Self {
        let (view_revision, _) = watch::channel(0);
        Self {
            notify: Arc::new(Notify::new()),
            view_change_quiet_period,
            generation_adoption_after: Arc::new(SyncMutex::new(None)),
            split_pruned_workloads: Arc::new(SyncMutex::new(HashSet::new())),
            view_revision,
        }
    }

    /// Requests one local reconciliation pass without changing replicated service state.
    pub fn request_reconcile(&self) {
        self.notify.notify_one();
    }

    /// Defers new generation adoption while membership and replicated inventory settle.
    pub(crate) fn request_view_change_reconcile(&self) {
        let deadline = Instant::now() + self.view_change_quiet_period;
        let mut current = self.generation_adoption_after.lock();
        if current.is_none_or(|current| current < deadline) {
            *current = Some(deadline);
        }
        drop(current);
        self.view_revision
            .send_modify(|revision| *revision = revision.wrapping_add(1));
        self.request_reconcile();
    }

    /// Starts a cancellable generation execution after the current view has remained quiet.
    pub(crate) fn begin_generation_execution(&self) -> Option<GenerationExecutionGuard> {
        // Subscribe before checking the deadline. A transition after this point either closes the
        // gate or changes this receiver, so an adopter cannot slip through the boundary unnoticed.
        let mut view_revision = self.view_revision.subscribe();
        let expected_revision = *view_revision.borrow_and_update();
        let now = Instant::now();
        let mut deadline = self.generation_adoption_after.lock();
        if deadline.is_some_and(|deadline| deadline > now) {
            return None;
        }
        *deadline = None;
        Some(GenerationExecutionGuard {
            view_revision,
            expected_revision,
        })
    }

    /// Returns the local cluster-view revision used to invalidate placement proposals.
    pub(crate) fn current_view_revision(&self) -> u64 {
        *self.view_revision.borrow()
    }

    /// Remembers workload rows deliberately pruned while installing a partitioned split view.
    pub(crate) fn remember_split_pruned_workloads(&self, task_ids: &[Uuid]) {
        self.split_pruned_workloads
            .lock()
            .extend(task_ids.iter().copied());
    }

    /// Returns whether a missing workload row was deliberately pruned by a split transition.
    pub(crate) fn workload_was_split_pruned(&self, task_id: Uuid) -> bool {
        self.split_pruned_workloads.lock().contains(&task_id)
    }

    /// Clears split-pruning evidence after the partitions merge back into one workload view.
    pub(crate) fn clear_split_pruned_workloads(&self) {
        self.split_pruned_workloads.lock().clear();
    }

    /// Waits until a local service reconciliation pass is requested.
    pub(crate) async fn wait_for_reconcile(&self) {
        self.notify.notified().await;
    }
}

impl GenerationExecutionGuard {
    /// Waits until a cluster transition invalidates the view used by this execution.
    pub(crate) async fn cancelled(&mut self) {
        loop {
            if *self.view_revision.borrow() != self.expected_revision {
                return;
            }
            if self.view_revision.changed().await.is_err() {
                return;
            }
        }
    }
}

impl Default for ServiceReconcileTrigger {
    /// Creates a trigger with the production post-view-change quiet window.
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome returned when submitting a service deployment request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceDeploymentOutcome {
    Accepted,
    Unchanged,
}

/// Result returned by deployment submission APIs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceDeploymentSubmission {
    pub service_id: Uuid,
    pub outcome: ServiceDeploymentOutcome,
}

/// Deployment-time service policies and prerequisites supplied by RPC or tests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceDeploymentOptions {
    pub update_strategy: ServiceUpdateStrategy,
    pub deployment_policy: ServiceDeploymentPolicy,
    pub admission_policy: WorkloadAdmissionPolicy,
    pub required_networks: Vec<WorkloadNetworkRequirement>,
}

/// Aggregated task-template rollout progress returned by targeted service status calls.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceTaskProgressSnapshot {
    pub name: String,
    pub desired: u32,
    pub assigned: u32,
    pub pending: u32,
    pub pulling: u32,
    pub creating: u32,
    pub volume_unavailable: u32,
    pub running: u32,
    pub paused: u32,
    pub stopping: u32,
    pub stopped: u32,
    pub failed: u32,
    pub exited: u32,
    pub unknown: u32,
    pub detail: Option<String>,
}

impl ServiceTaskProgressSnapshot {
    /// Builds an empty aggregate row for one desired task template.
    fn new(name: impl Into<String>, desired: u32) -> Self {
        Self {
            name: name.into(),
            desired,
            ..Self::default()
        }
    }

    /// Records one visible workload phase into this template aggregate.
    fn record_phase(
        &mut self,
        phase: &WorkloadPhase,
        phase_reason: Option<&str>,
        phase_progress: Option<&str>,
    ) {
        match phase {
            WorkloadPhase::Pending => self.pending = self.pending.saturating_add(1),
            WorkloadPhase::Pulling => self.pulling = self.pulling.saturating_add(1),
            WorkloadPhase::Creating => self.creating = self.creating.saturating_add(1),
            WorkloadPhase::VolumeUnavailable => {
                self.volume_unavailable = self.volume_unavailable.saturating_add(1);
            }
            WorkloadPhase::Running => self.running = self.running.saturating_add(1),
            WorkloadPhase::Paused => self.paused = self.paused.saturating_add(1),
            WorkloadPhase::Stopping => self.stopping = self.stopping.saturating_add(1),
            WorkloadPhase::Stopped => self.stopped = self.stopped.saturating_add(1),
            WorkloadPhase::Failed => self.failed = self.failed.saturating_add(1),
            WorkloadPhase::Exited(_) => self.exited = self.exited.saturating_add(1),
            WorkloadPhase::Unknown => self.unknown = self.unknown.saturating_add(1),
        }

        self.remember_detail(phase_reason.or(phase_progress));
    }

    /// Records one assigned workload id whose replicated row is not visible yet.
    fn record_unknown(&mut self, task_id: Uuid, reason: &dyn std::fmt::Display) {
        self.unknown = self.unknown.saturating_add(1);
        let task_id = short_uuid(task_id);
        self.remember_detail(Some(&format!("task {task_id} not visible: {reason}")));
    }

    /// Records one human-readable detail without replacing an earlier useful reason.
    fn remember_detail(&mut self, detail: Option<&str>) {
        if self.detail.is_some() {
            return;
        }

        self.detail = detail
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
    }
}

#[derive(Clone)]
pub struct ServiceController {
    registry: ServiceRegistry,
    workload_manager: WorkloadManager,
    cluster_registry: Registry,
    network_registry: NetworkRegistry,
    network_controller: Option<NetworkController>,
    network_prerequisites: WorkloadNetworkPrerequisites,
    volume_registry: VolumeRegistry,
    gossip_tx: Sender<Message>,
    gossip_rx: Receiver<Message>,
    local_node_id: Uuid,
    health_monitor: Arc<HealthMonitor>,
    inflight_slots: Arc<AsyncMutex<HashSet<SlotKey>>>,
    inflight_generations: Arc<AsyncMutex<HashSet<ServiceGenerationExecutionKey>>>,
    generation_retry_after: Arc<AsyncMutex<HashMap<ServiceGenerationExecutionKey, Instant>>>,
    inflight_reconciles: Arc<SyncMutex<HashMap<Uuid, bool>>>,
    inflight_traffic_publish_waiters: Arc<AsyncMutex<HashSet<Uuid>>>,
    slot_missing_after: Arc<AsyncMutex<HashMap<SlotKey, Instant>>>,
    slot_rebalance_after: Arc<AsyncMutex<HashMap<SlotKey, Instant>>>,
    slot_rebalance_plans: Arc<AsyncMutex<HashMap<SlotKey, SlotRebalancePlan>>>,
    reconcile_scan: Arc<SyncMutex<Option<ServiceReconcileScan>>>,
    autoscale_signals: Arc<AsyncMutex<AutoscaleSignalStore>>,
    autoscale_local_samples: Arc<AsyncMutex<AutoscaleLocalSampleStore>>,
    autoscale_inflight: Arc<AtomicBool>,
    reconcile_trigger: ServiceReconcileTrigger,
    timing: ServiceControllerTiming,
}

/// Stable key for one in-flight service generation execution owned by this node.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
struct ServiceGenerationExecutionKey {
    service_id: Uuid,
    manifest_id: Uuid,
    service_epoch: u64,
}

impl ServiceGenerationExecutionKey {
    /// Builds one in-flight generation key from the replicated service spec identity tuple.
    fn from_spec(spec: &ServiceSpecValue) -> Self {
        Self {
            service_id: spec.id,
            manifest_id: spec.manifest_id,
            service_epoch: spec.service_epoch,
        }
    }
}

/// Resets the autoscale tick guard after one local background pass completes.
struct AutoscaleInflightGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for AutoscaleInflightGuard {
    /// Clears the shared autoscale in-flight flag when a spawned tick exits.
    fn drop(&mut self) {
        self.flag.store(false, AtomicOrdering::Release);
    }
}

/// Local guard that keeps one service reconciliation pass exclusive per controller.
struct ServiceReconcileGuard {
    service_id: Uuid,
    inflight: Arc<SyncMutex<HashMap<Uuid, bool>>>,
    trigger: ServiceReconcileTrigger,
}

impl ServiceReconcileGuard {
    /// Starts a pass or remembers new inputs for another scan when the running pass finishes.
    fn try_start(
        service_id: Uuid,
        inflight: &Arc<SyncMutex<HashMap<Uuid, bool>>>,
        trigger: &ServiceReconcileTrigger,
        reason: ServiceReconcileScanReason,
    ) -> Option<Self> {
        let mut running = inflight.lock();
        if let Some(needs_follow_up) = running.get_mut(&service_id) {
            if reason == ServiceReconcileScanReason::ChangedInputs {
                *needs_follow_up = true;
            }
            return None;
        }
        running.insert(service_id, false);

        Some(Self {
            service_id,
            inflight: inflight.clone(),
            trigger: trigger.clone(),
        })
    }
}

impl Drop for ServiceReconcileGuard {
    /// Releases the service and requests another scan if one was skipped while it was busy.
    /// The scan has already recorded its input clocks, so a normal tick may not process it again.
    fn drop(&mut self) {
        let needs_follow_up = self.inflight.lock().remove(&self.service_id) == Some(true);
        if needs_follow_up {
            self.trigger.request_reconcile();
        }
    }
}

pub struct ServiceControllerConfig {
    pub registry: ServiceRegistry,
    pub workload_manager: WorkloadManager,
    pub cluster_registry: Registry,
    pub network_registry: NetworkRegistry,
    pub network_controller: Option<NetworkController>,
    pub network_prerequisites: WorkloadNetworkPrerequisites,
    pub volume_registry: VolumeRegistry,
    pub gossip_tx: Sender<Message>,
    pub gossip_rx: Receiver<Message>,
    pub local_node_id: Uuid,
    pub health_monitor: Arc<HealthMonitor>,
    pub reconcile_trigger: ServiceReconcileTrigger,
    pub timing: ServiceControllerTiming,
}

impl ServiceController {
    /// Creates a service controller bound to the local node and shared cluster state.
    pub fn new(config: ServiceControllerConfig) -> Self {
        let ServiceControllerConfig {
            registry,
            workload_manager,
            cluster_registry,
            network_registry,
            network_controller,
            network_prerequisites,
            volume_registry,
            gossip_tx,
            gossip_rx,
            local_node_id,
            health_monitor,
            reconcile_trigger,
            timing,
        } = config;
        Self {
            registry,
            workload_manager,
            cluster_registry,
            network_registry,
            network_controller,
            network_prerequisites,
            volume_registry,
            gossip_tx,
            gossip_rx,
            local_node_id,
            health_monitor,
            inflight_slots: Arc::new(AsyncMutex::new(HashSet::new())),
            inflight_generations: Arc::new(AsyncMutex::new(HashSet::new())),
            generation_retry_after: Arc::new(AsyncMutex::new(HashMap::new())),
            inflight_reconciles: Arc::new(SyncMutex::new(HashMap::new())),
            inflight_traffic_publish_waiters: Arc::new(AsyncMutex::new(HashSet::new())),
            slot_missing_after: Arc::new(AsyncMutex::new(HashMap::new())),
            slot_rebalance_after: Arc::new(AsyncMutex::new(HashMap::new())),
            slot_rebalance_plans: Arc::new(AsyncMutex::new(HashMap::new())),
            reconcile_scan: Arc::new(SyncMutex::new(None)),
            autoscale_signals: Arc::new(AsyncMutex::new(AutoscaleSignalStore::default())),
            autoscale_local_samples: Arc::new(
                AsyncMutex::new(AutoscaleLocalSampleStore::default()),
            ),
            autoscale_inflight: Arc::new(AtomicBool::new(false)),
            reconcile_trigger,
            timing,
        }
    }

    /// Runs the service controller loop, handling gossip events and periodic rescheduling.
    pub async fn run(&mut self) {
        let mut reschedule_tick = interval(self.timing.reschedule_tick);
        let mut autoscale_tick = interval(self.timing.autoscale_tick);
        reschedule_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        autoscale_tick.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = reschedule_tick.tick() => {
                    if let Err(err) = self.reconcile_services(false).await {
                        tracing::warn!(
                            target: "services",
                            "failed to reconcile service replicas: {err}"
                        );
                    }
                }
                _ = self.reconcile_trigger.wait_for_reconcile() => {
                    if let Err(err) = self.reconcile_services(true).await {
                        tracing::warn!(
                            target: "services",
                            "failed to reconcile service replicas: {err}"
                        );
                    }
                }
                _ = autoscale_tick.tick() => {
                    self.spawn_autoscale_tick();
                }
                message = self.gossip_rx.recv() => {
                    let Ok(message) = message else { break; };
                    if let Message::Service { event, view, .. } = message
                        && let Err(err) = self.handle_event(view, *event).await {
                            tracing::warn!(
                                target: "services",
                                "failed to apply service gossip event: {err}"
                            );
                        }
                }
            }
        }
    }

    /// Spawns one guarded local autoscale tick without blocking service reconciliation.
    fn spawn_autoscale_tick(&self) {
        if self
            .autoscale_inflight
            .compare_exchange(false, true, AtomicOrdering::AcqRel, AtomicOrdering::Acquire)
            .is_err()
        {
            tracing::debug!(
                target: "services",
                "skipping autoscale tick while previous tick is still running"
            );
            return;
        }

        let controller = self.clone();
        tokio::task::spawn_local(async move {
            let _guard = AutoscaleInflightGuard {
                flag: controller.autoscale_inflight.clone(),
            };
            controller.run_autoscale_tick().await;
        });
    }

    /// Runs one bounded autoscale control pass from the service controller loop.
    async fn run_autoscale_tick(&self) {
        let emit_timeout = Duration::from_secs(autoscale::AUTOSCALE_LOCAL_EMIT_TIMEOUT_SECS);
        match timeout(emit_timeout, self.emit_local_autoscale_signals()).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                tracing::warn!(
                    target: "services",
                    "failed to emit local autoscale signals: {err:#}"
                );
            }
            Err(_) => {
                tracing::warn!(
                    target: "services",
                    timeout_secs = autoscale::AUTOSCALE_LOCAL_EMIT_TIMEOUT_SECS,
                    "local autoscale telemetry emit timed out"
                );
            }
        }

        if let Err(err) = self.reconcile_autoscale_decisions().await {
            tracing::warn!(
                target: "services",
                "failed to reconcile autoscale decisions: {err:#}"
            );
        }
    }

    /// Schedules an asynchronous stop for the provided service id. The caller receives an
    /// acknowledgement once the stop request is queued; actual teardown proceeds in the
    /// background so the CLI stays responsive.
    pub async fn submit_stop(&self, id: Uuid) -> anyhow::Result<()> {
        let mut spec = self
            .registry
            .get(id)?
            .ok_or_else(|| anyhow!("service '{}' not found", id))?;

        match spec.status() {
            ServiceStatus::Stopping => {
                tracing::info!(
                    target: "services",
                    "service '{}' ({id}) already stopping",
                    spec.service_name
                );
                return Ok(());
            }
            ServiceStatus::Stopped => {
                tracing::info!(
                    target: "services",
                    "service '{}' ({id}) already stopped",
                    spec.service_name
                );
                return Ok(());
            }
            _ => {}
        }

        spec.set_status(ServiceStatus::Stopping);
        self.apply_upsert(spec.clone()).await?;
        self.broadcast(ServiceEvent::Upsert(spec.clone())).await?;

        tracing::info!(
            target: "services",
            "queuing stop for service '{}' ({id})",
            spec.service_name
        );

        let controller = self.clone();
        tokio::task::spawn_local(async move {
            if let Err(err) = controller.execute_stop(spec).await {
                tracing::warn!(
                    target: "services",
                    "service stop failed: {err}"
                );
            }
        });

        Ok(())
    }

    pub fn list_services(&self) -> anyhow::Result<Vec<ServiceSpecValue>> {
        let mut specs = self.registry.list()?;
        specs.retain(|spec| spec.status() != ServiceStatus::Stopped);
        Ok(specs)
    }

    /// Returns observed replicas across generations, including retained terminal tasks for diagnosis.
    pub(crate) async fn tasks_for_service(
        &self,
        service_name: &str,
    ) -> anyhow::Result<Vec<WorkloadSpec>> {
        self.workload_manager.service_workloads(service_name).await
    }

    /// Reuses the workload index to return only the identity needed for service exec.
    pub(crate) async fn select_exec_task(
        &self,
        service_name: &str,
        template: &str,
        replica: Option<u16>,
    ) -> anyhow::Result<Option<(Uuid, u16)>> {
        self.workload_manager
            .select_service_exec_task(service_name, template, replica)
            .await
    }

    /// Builds task-template aggregate progress for one service status request.
    ///
    /// Large service generations publish compact per-node progress records. When those records
    /// prove a single-template generation is fully running, status can return the aggregate without
    /// inspecting every replica row. Partial, failed, or multi-template generations still use exact
    /// task-row inspection because compact progress is not template-granular yet.
    pub async fn task_progress_for_service(
        &self,
        service: &ServiceSpecValue,
    ) -> anyhow::Result<Vec<ServiceTaskProgressSnapshot>> {
        match self
            .workload_manager
            .service_generation_progress(service.id, service.service_epoch)
            .await
        {
            Ok(progress) => {
                if let Some(rows) = compact_running_task_progress_for_service(service, &progress) {
                    return Ok(rows);
                }
            }
            Err(err) => {
                tracing::debug!(
                    target: "services",
                    "failed to load compact progress for service '{}' status snapshot: {err:#}",
                    service.service_name
                );
            }
        }

        let mut rows: Vec<ServiceTaskProgressSnapshot> = service
            .task_templates
            .iter()
            .map(|template| {
                ServiceTaskProgressSnapshot::new(&template.name, u32::from(template.replicas))
            })
            .collect();

        let template_lookup: HashMap<String, usize> = rows
            .iter()
            .enumerate()
            .map(|(idx, row)| (row.name.clone(), idx))
            .collect();
        let slot_templates = service_slot_template_names(service);

        for (slot_idx, task_id) in service.assigned_replica_ids().iter().enumerate() {
            let Some(expected_template) = slot_templates.get(slot_idx) else {
                continue;
            };
            let Some(mut row_idx) = template_lookup.get(expected_template).copied() else {
                continue;
            };

            rows[row_idx].assigned = rows[row_idx].assigned.saturating_add(1);

            match self.workload_manager.inspect_workload(*task_id).await {
                Ok(workload) => {
                    if let Some(owner) = workload
                        .service_owner()
                        .filter(|owner| owner.service_name == service.service_name)
                        && let Some(owner_idx) = template_lookup.get(&owner.template).copied()
                        && owner_idx != row_idx
                    {
                        rows[row_idx].assigned = rows[row_idx].assigned.saturating_sub(1);
                        rows[owner_idx].assigned = rows[owner_idx].assigned.saturating_add(1);
                        row_idx = owner_idx;
                    }

                    rows[row_idx].record_phase(
                        &workload.state,
                        workload.phase_reason.as_deref(),
                        workload.phase_progress.as_deref(),
                    );
                }
                Err(err) => rows[row_idx].record_unknown(*task_id, &err),
            }
        }

        for row in &mut rows {
            if row.assigned < row.desired {
                let missing = row.desired.saturating_sub(row.assigned);
                row.remember_detail(Some(&format!(
                    "{missing} replica slot(s) waiting for assignment"
                )));
            }
        }

        Ok(rows)
    }

    async fn handle_event(&self, view: ClusterViewId, event: ServiceEvent) -> anyhow::Result<()> {
        if self.cluster_registry.cluster_view().active_view() != view {
            return Ok(());
        }

        match event {
            ServiceEvent::Upsert(spec) => {
                let service_id = spec.id;
                self.apply_upsert_in_view(spec, Some(view)).await?;
                self.maybe_spawn_generation_execution_for_service(service_id)
                    .await;
            }
            ServiceEvent::Remove(mut spec) => {
                spec.set_status(ServiceStatus::Stopped);
                self.apply_upsert_in_view(spec, Some(view)).await?;
            }
        }
        Ok(())
    }

    /// Queues the current service state for peers in the active view.
    async fn broadcast(&self, event: ServiceEvent) -> anyhow::Result<()> {
        let view = self.cluster_registry.cluster_view().active_view();
        self.broadcast_in_view(view, event).await
    }

    /// Keeps the authorizing view attached to a service update until it is sent.
    async fn broadcast_in_view(
        &self,
        view: ClusterViewId,
        event: ServiceEvent,
    ) -> anyhow::Result<()> {
        let id = Uuid::new_v4();
        self.gossip_tx
            .send(Message::Service {
                id,
                event: Box::new(event),
                view,
            })
            .await
            .map_err(|e| anyhow::anyhow!("failed to enqueue service gossip: {e}"))
    }

    /// Checks services when replicated inputs change or the periodic safety sweep becomes due.
    async fn reconcile_services(&self, force: bool) -> anyhow::Result<()> {
        let due_reconcile_deadline = self.has_due_reconcile_deadline().await;
        let view = self.cluster_registry.cluster_view().installation();
        let health_snapshot = Arc::new(self.health_monitor.snapshot());
        let eligible_nodes =
            Arc::new(self.collect_eligible_nodes_from_snapshot(health_snapshot.as_ref()));
        let inputs = ServiceReconcileInputs {
            service_clock: self.registry.change_clock(),
            workload_clock: self.workload_manager.workload_change_clock(),
            peer_clock: self.cluster_registry.peer_store_change_clock(),
            view_revision: self.reconcile_trigger.current_view_revision(),
            eligible_nodes: eligible_nodes.as_ref().clone(),
        };
        let Some(reason) = service_reconcile_scan_due(
            &mut self.reconcile_scan.lock(),
            inputs,
            Instant::now(),
            force || due_reconcile_deadline,
        ) else {
            return Ok(());
        };

        let specs = self.registry.list()?;
        if specs.is_empty() {
            return Ok(());
        }

        let mut active_specs = Vec::new();
        let mut inactive_specs = Vec::new();

        for spec in specs {
            self.maybe_spawn_generation_execution(spec.clone(), eligible_nodes.as_ref())
                .await;

            if should_reconcile_status(spec.status()) {
                let Some(guard) = ServiceReconcileGuard::try_start(
                    spec.id,
                    &self.inflight_reconciles,
                    &self.reconcile_trigger,
                    reason,
                ) else {
                    continue;
                };
                active_specs.push((spec, guard));
                continue;
            }

            if should_drain_local_tasks(spec.status()) {
                inactive_specs.push(spec);
            }
        }

        if active_specs.is_empty() && inactive_specs.is_empty() {
            return Ok(());
        }

        let inventory = Arc::new(self.collect_task_inventory().await?);

        for (spec, service_guard) in active_specs {
            let controller = self.clone();
            let inventory = inventory.clone();
            let health_snapshot = health_snapshot.clone();
            let eligible_nodes = eligible_nodes.clone();
            tokio::task::spawn_local(async move {
                let _service_guard = service_guard;
                if let Err(err) = controller
                    .reconcile_service(
                        view,
                        spec,
                        inventory.as_ref(),
                        health_snapshot.as_ref(),
                        eligible_nodes.as_ref(),
                    )
                    .await
                {
                    tracing::warn!(
                        target: "services",
                        "service reconciliation failed: {err}"
                    );
                }
            });
        }

        for spec in inactive_specs {
            self.reconcile_inactive_service(spec, inventory.as_ref())
                .await;
        }

        Ok(())
    }

    /// Consumes due local retry timers so deferred service work receives one follow-up scan.
    async fn has_due_reconcile_deadline(&self) -> bool {
        let now = Instant::now();
        let mut generation_retries = self.generation_retry_after.lock().await;
        if consume_elapsed_deadlines(&mut generation_retries, now) {
            return true;
        }
        drop(generation_retries);

        if self
            .slot_missing_after
            .lock()
            .await
            .values()
            .any(|deadline| now >= *deadline)
        {
            return true;
        }

        let mut cooldowns = self.slot_rebalance_after.lock().await;
        let cooldown_elapsed = consume_elapsed_deadlines(&mut cooldowns, now);
        if cooldown_elapsed {
            return true;
        }
        let cooling_slots = cooldowns.keys().cloned().collect::<HashSet<_>>();
        drop(cooldowns);

        let plans = self.slot_rebalance_plans.lock().await;
        plans.iter().any(|(key, plan)| {
            !cooling_slots.contains(key)
                && now.saturating_duration_since(plan.observed_at)
                    >= self.timing.rebalance_plan_stability
        })
    }

    /// Collects a cluster-wide task inventory snapshot to support reconciliation decisions.
    async fn collect_task_inventory(&self) -> anyhow::Result<TaskInventory> {
        let specs = self
            .workload_manager
            .list_workloads(&TaskStateFilter::all())
            .await?;
        Ok(TaskInventory::from_specs(specs))
    }

    /// Builds the deterministic set of nodes eligible to host service replicas from peer metadata.
    fn collect_eligible_nodes(&self) -> Vec<Uuid> {
        let health_snapshot = self.health_monitor.snapshot();
        self.collect_eligible_nodes_from_snapshot(&health_snapshot)
    }

    /// Builds the deterministic set of nodes eligible to host service replicas from peer metadata.
    ///
    /// Down nodes are excluded so deterministic slot ownership and repair placement stay on live
    /// peers after SWIM marks a member unavailable.
    fn collect_eligible_nodes_from_snapshot(
        &self,
        health_snapshot: &HashMap<Uuid, HealthStatus>,
    ) -> Vec<Uuid> {
        let peer_states = self
            .cluster_registry
            .known_peers()
            .unwrap_or_default()
            .into_iter()
            .map(|peer_id| {
                (
                    peer_id,
                    self.cluster_registry.peer_schedulable(peer_id),
                    node_is_down(peer_id, health_snapshot),
                )
            });
        build_eligible_nodes(
            self.local_node_id,
            self.cluster_registry.peer_schedulable(self.local_node_id),
            node_is_down(self.local_node_id, health_snapshot),
            peer_states,
        )
    }

    /// Reads labels, architectures, and runtime contracts used to target service replicas.
    fn placement_nodes_for(&self, node_ids: &[Uuid]) -> Vec<ServicePlacementNode> {
        node_ids
            .iter()
            .copied()
            .map(|node_id| {
                let Some(peer) = self.cluster_registry.peer_latest_value(node_id) else {
                    return ServicePlacementNode {
                        placement: PlacementNode {
                            node_id,
                            ..Default::default()
                        },
                        runtime_support: Default::default(),
                    };
                };

                ServicePlacementNode {
                    placement: PlacementNode::new(
                        node_id,
                        peer.hostname,
                        peer.address,
                        peer.platform_os,
                        peer.platform_arch,
                        peer.labels.labels,
                    ),
                    runtime_support: peer.runtime_support,
                }
            })
            .collect()
    }

    /// Returns true when peer metadata marks the provided node as actively draining.
    ///
    /// Slot reconciliation uses this to treat replicas on maintenance nodes as explicit drift so
    /// evacuation bypasses the normal proactive rebalance gates.
    fn node_drain_requested(&self, node_id: Uuid) -> bool {
        self.cluster_registry
            .peer_scheduling(node_id)
            .map(|state| state.drain_requested)
            .unwrap_or(false)
    }

    /// Waits until a deployment converges or repeatedly reports terminal unhealthy states.
    ///
    /// Pending launch phases (`pending`, `pulling`, `creating`) do not consume the failure
    /// budget, which prevents slow image pulls from being marked failed by readiness timing
    /// alone.
    async fn await_service_readiness(self, initial_spec: ServiceSpecValue) {
        start_readiness_wait(self, initial_spec).await;
    }

    /// Runs the local stop workflow for a service that originated on this node.
    async fn execute_stop(self, mut spec: ServiceSpecValue) -> anyhow::Result<()> {
        let service_name = spec.service_name.clone();
        spec.set_status(ServiceStatus::Stopped);
        self.apply_upsert(spec.clone()).await?;
        self.broadcast(ServiceEvent::Upsert(spec)).await?;
        tracing::info!(
            target: "services",
            "service '{}' stop propagated",
            service_name
        );
        Ok(())
    }

    /// Applies a service change made by this controller.
    async fn apply_upsert(&self, spec: ServiceSpecValue) -> anyhow::Result<()> {
        self.apply_upsert_in_view(spec, None).await
    }

    /// Saves a service update against the latest row and checks the view of queued peer updates.
    async fn apply_upsert_in_view(
        &self,
        spec: ServiceSpecValue,
        view: Option<ClusterViewId>,
    ) -> anyhow::Result<()> {
        let mut previous = None;
        let write = self
            .registry
            .update_in_view(spec.id, view, |current| {
                if !should_accept_update(current.as_ref(), &spec) {
                    return None;
                }

                previous = current;
                Some(spec.clone())
            })
            .await;

        match write {
            Ok(false) => return Ok(()),
            Ok(true) => {}
            Err(error) => {
                if matches!(&*error, mantissa_store::error::Error::Io(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock)
                {
                    return Ok(());
                }
                return Err(anyhow::Error::new(*error).context("save service update"));
            }
        }

        self.schedule_ingress_pool_network_reconcile(previous.as_ref(), &spec)
            .await;

        if should_stop_tasks(previous.as_ref(), &spec) {
            let controller = self.clone();
            tokio::task::spawn_local(async move {
                controller.stop_tasks(&spec).await;
            });
        }

        Ok(())
    }

    /// Queue network reconciliation for ingress-pool public endpoints affected by a service row.
    async fn schedule_ingress_pool_network_reconcile(
        &self,
        previous: Option<&ServiceSpecValue>,
        next: &ServiceSpecValue,
    ) {
        let Some(controller) = &self.network_controller else {
            return;
        };

        let mut network_ids = previous
            .into_iter()
            .flat_map(Self::service_ingress_pool_network_ids)
            .chain(Self::service_ingress_pool_network_ids(next))
            .collect::<Vec<_>>();
        network_ids.sort_unstable();
        network_ids.dedup();

        for network_id in network_ids {
            controller.schedule_spec_change(network_id).await;
        }
    }

    /// Return service networks whose public ingress policy needs an ingress-pool participant.
    fn service_ingress_pool_network_ids(spec: &ServiceSpecValue) -> Vec<Uuid> {
        let mut network_ids = Vec::new();
        for template in &spec.task_templates {
            if template.public_port().is_none() {
                continue;
            }
            if !matches!(
                template.public_ingress,
                PublicIngressPolicy::IngressPool { .. }
            ) {
                continue;
            }
            network_ids.extend(template.networks.iter().map(|network| network.network_id));
        }
        network_ids
    }

    async fn stop_tasks(&self, spec: &ServiceSpecValue) {
        let inventory = match self.collect_task_inventory().await {
            Ok(snapshot) => snapshot,
            Err(err) => {
                tracing::warn!(
                    target: "services",
                    "failed to collect task inventory while stopping service {}: {err}",
                    spec.service_name
                );
                return;
            }
        };
        self.stop_local_service_tasks(spec, &inventory).await;
    }

    /// Continuously drains local tasks for services that are stopping or already inactive.
    ///
    /// Nodes can briefly lag the final `Stopped` propagation and remain on `Stopping`, but they
    /// must still keep draining local tasks during that window so stop progress does not depend on
    /// one more gossip/sync round.
    async fn reconcile_inactive_service(&self, spec: ServiceSpecValue, inventory: &TaskInventory) {
        self.stop_local_service_tasks(&spec, inventory).await;
    }

    /// Stops local tasks from this service generation and earlier ones, including tasks
    /// the service no longer lists as assigned.
    async fn stop_local_service_tasks(&self, spec: &ServiceSpecValue, inventory: &TaskInventory) {
        let spawn_stop_reconcile = |workload_manager: crate::workload::manager::WorkloadManager,
                                    service_name: String,
                                    task_id: Uuid| {
            tokio::task::spawn_local(async move {
                if let Err(err) = workload_manager.reconcile_requested_stop(task_id).await {
                    tracing::warn!(
                        target: "services",
                        "failed to finish stop cleanup for task {task_id} in service {service_name}: {err}",
                    );
                }
            });
        };
        let desired_ids: HashSet<Uuid> = spec.assigned_replica_ids().into_iter().collect();
        let service_tasks = inventory.service_task_snapshot(&spec.service_name, desired_ids);
        for task_id in service_tasks.all_known_task_ids() {
            let Some(task) = inventory.by_id.get(&task_id) else {
                continue;
            };

            if task.node_id != self.local_node_id {
                continue;
            }

            // A worker can receive the next generation's task before its service update.
            // The previous generation's stop must leave that task running.
            if task
                .service_owner()
                .is_some_and(|owner| owner.service_epoch > spec.service_epoch)
            {
                continue;
            }

            if matches!(task.state, WorkloadPhase::Stopping | WorkloadPhase::Stopped) {
                spawn_stop_reconcile(
                    self.workload_manager.clone(),
                    spec.service_name.clone(),
                    task_id,
                );
                continue;
            }

            match self.workload_manager.request_workload_stop(task_id).await {
                Ok(updated) => {
                    if updated.node_id == self.local_node_id {
                        spawn_stop_reconcile(
                            self.workload_manager.clone(),
                            spec.service_name.clone(),
                            task_id,
                        );
                    }
                }
                Err(err) => {
                    let message = err.to_string();
                    tracing::warn!(
                        target: "services",
                        "failed to stop task {task_id} for service {}: {message}",
                        spec.service_name
                    );
                }
            }
        }
    }

    /// Best-effort steady-state publication for a running desired task.
    ///
    /// Reconciliation uses this to self-heal publication after restart or attachment refresh even
    /// when no explicit rollout handoff is in flight.
    async fn publish_running_task_traffic_best_effort(&self, service_name: &str, task_id: Uuid) {
        match self
            .workload_manager
            .ensure_task_service_traffic_ready(task_id)
            .await
        {
            Ok(true) => {}
            Ok(false) => {
                self.spawn_task_traffic_publish_waiter(
                    service_name.to_string(),
                    task_id,
                    Duration::from_secs(30),
                )
                .await;
            }
            Err(err) => {
                tracing::warn!(
                    target: "services",
                    service = %service_name,
                    task = %task_id,
                    "failed to check running task traffic publication readiness: {err:#}"
                );
            }
        }
    }

    /// Starts one background waiter that publishes a task once its attachments are traffic-ready.
    ///
    /// Publication intent can precede attachment replication during initial deployment and
    /// convergence after partitions. This preserves the intent without blocking service
    /// reconciliation or spawning duplicate waiters for the same task.
    async fn spawn_task_traffic_publish_waiter(
        &self,
        service_name: String,
        task_id: Uuid,
        timeout: Duration,
    ) {
        let mut guard = self.inflight_traffic_publish_waiters.lock().await;
        if !guard.insert(task_id) {
            return;
        }
        drop(guard);

        let workload_manager = self.workload_manager.clone();
        let waiters = self.inflight_traffic_publish_waiters.clone();
        tokio::task::spawn_local(async move {
            let result = workload_manager
                .publish_task_traffic_when_ready(task_id, timeout)
                .await;
            if let Err(err) = result {
                tracing::warn!(
                    target: "services",
                    service = %service_name,
                    task = %task_id,
                    "failed to publish running task traffic after readiness wait: {err:#}"
                );
            }

            let mut guard = waiters.lock().await;
            guard.remove(&task_id);
        });
    }

    #[allow(dead_code)]
    pub fn registry(&self) -> &ServiceRegistry {
        &self.registry
    }
}

/// Builds the template name associated with each flattened service replica slot.
fn service_slot_template_names(service: &ServiceSpecValue) -> Vec<String> {
    let desired: usize = service
        .task_templates
        .iter()
        .map(|template| template.replicas as usize)
        .sum();
    let mut slots = Vec::with_capacity(desired);
    for template in &service.task_templates {
        for _ in 0..template.replicas {
            slots.push(template.name.clone());
        }
    }
    slots
}

/// Builds a status snapshot from compact progress when it is exact enough for API output.
///
/// Compact service progress is currently aggregated by node, not by task template. A single
/// template service has no ambiguity, so an all-running compact projection is equivalent to the
/// old per-task scan and avoids one workload lookup per replica. Other shapes still fall back to
/// the exact path in `task_progress_for_service`.
fn compact_running_task_progress_for_service(
    service: &ServiceSpecValue,
    progress: &[ServiceGenerationProgressRecord],
) -> Option<Vec<ServiceTaskProgressSnapshot>> {
    let [template] = service.task_templates.as_slice() else {
        return None;
    };

    let desired = u64::from(template.replicas);
    if desired == 0 {
        return Some(vec![ServiceTaskProgressSnapshot::new(&template.name, 0)]);
    }

    let mut observed = 0u64;
    let mut running = 0u64;
    for record in progress {
        if record.service_id != service.id || record.service_epoch != service.service_epoch {
            continue;
        }
        observed = observed.saturating_add(record.counts.observed);
        running = running.saturating_add(record.counts.running);
    }

    if observed < desired || running < desired {
        return None;
    }

    let desired = u32::from(template.replicas);
    let mut row = ServiceTaskProgressSnapshot::new(&template.name, desired);
    row.assigned = desired;
    row.running = desired;
    Some(vec![row])
}

/// Returns a short stable workload id for status details.
fn short_uuid(id: Uuid) -> String {
    id.to_string().chars().take(8).collect()
}

#[cfg(test)]
mod tests;
