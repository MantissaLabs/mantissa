use crate::cluster::ClusterViewId;
use crate::gossip::Message;
use crate::network::attachment::{AttachmentProvisioner, AttachmentProvisionerApi};
use crate::network::controller::NetworkController;
use crate::network::events::ForwardingEvent;
use crate::network::registry::NetworkRegistry;
use crate::network::types::NetworkServiceDependencyRequirement;
use crate::network::types::NetworkStatus;
use crate::registry::Registry;
use crate::runtime::set::RuntimeSet;
use crate::runtime::types::{
    RuntimeAttachOptions, RuntimeCapabilities, RuntimeError, RuntimeExecOptions, RuntimeExecResult,
    RuntimeInstanceRef, RuntimeLogFrame, RuntimeLogsOptions, RuntimeUsageSample,
};
use crate::scheduler::placement::ServicePlacementPreference;
use crate::scheduler::{Scheduler, SchedulerError, SlotId};
use crate::secrets::crypto::SecretKeyring;
use crate::secrets::registry::SecretRegistry;
use crate::services::registry::ServiceRegistry;
use crate::services::types::{ServiceSpecValue, compute_service_id};
use crate::store::replicated::workloads::WorkloadStore;
use crate::volumes::VolumeRegistry;
use crate::workload::model::{
    ExecutionPlatform, IsolationMode, ServiceGenerationProgressRecord, WorkloadAdmissionGroupPhase,
    WorkloadAdmissionGroupRecord, WorkloadAdmissionState, WorkloadEvent, WorkloadOwner,
    WorkloadPhase, WorkloadSpec, WorkloadStateFilter, WorkloadStatus, WorkloadStoreValue,
    WorkloadValue, compute_service_generation_progress_id, select_best_admission_group_record,
    select_best_service_generation_progress_record, select_removed_task_epoch,
    should_replace_workload_event,
};
pub(crate) use crate::workload::model::{
    merge_definition_into_value, merge_status_into_value, spec_to_status, spec_to_value,
    value_to_spec,
};
use crate::workload::types::{
    ResolvedExecutionSpec, WorkloadAdmissionMode, WorkloadAdmissionPolicy, WorkloadRestartPolicy,
};
use anyhow::{Context, anyhow};
use async_channel::{Receiver, Sender};
use chrono::{DateTime, Utc};
use mantissa_health::Status as HealthStatus;
use mantissa_protocol::server::cluster_session;
use mantissa_store::uuid_key::UuidKey;
use parking_lot::Mutex;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{
    Arc, Weak,
    atomic::{AtomicBool, Ordering},
};
use tokio::sync::{
    Mutex as AsyncMutex, Notify, RwLock, Semaphore,
    mpsc::{Receiver as MpscReceiver, Sender as MpscSender, UnboundedSender},
};
use tokio::time::{Duration, Instant, sleep, timeout};
use tokio_util::task::task_tracker::TaskTrackerToken;
use tracing::{debug, warn};
use uuid::Uuid;

mod launch;
mod local;
mod planner;
mod remote_advisory;
mod reservation;
mod restart;
mod runtime;
mod secrets;
mod state;
mod submissions;
mod volumes;

#[cfg(test)]
mod tests;

use self::planner::{RemoteStartPlan, SchedulingError};
use self::remote_advisory::RemotePrepareFeedbackRegistry;
use self::reservation::{
    DEFAULT_PREPARED_LEASE_TTL_MS, ExecutionError, RemoteGroupReservation, RemoteReservation,
    ReservedResources,
};
pub(crate) use self::submissions::WorkloadSubmissions;

#[cfg(test)]
pub(crate) use crate::workload::model::should_accept_incoming_workload_value as should_accept_incoming_workload_value_for_tests;
/// Maximum number of concurrent image pulls executed per node.
const IMAGE_PULL_MAX_CONCURRENCY: usize = 2;
/// Maximum placement/reservation attempts for one workload start transaction.
const WORKLOAD_START_MAX_ATTEMPTS: usize = 5;
/// Backoff before retrying a start when remote secret material has not converged yet.
const REMOTE_SECRET_RETRY_DELAY: Duration = Duration::from_millis(200);
/// Stops a stalled secret readiness RPC from blocking workload admission indefinitely.
const REMOTE_SECRET_CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum time one dirty workload update may wait before it is flushed into the shared gossip queue.
const WORKLOAD_GOSSIP_FLUSH_INTERVAL: Duration = Duration::from_millis(100);
/// Number of fanout rounds one logical workload update should survive before it ages out.
const WORKLOAD_GOSSIP_COVERAGE_ROUNDS: usize = 3;
/// Maximum time a caller may wait for one best-effort workload repair hint.
const WORKLOAD_REPAIR_HINT_TIMEOUT: Duration = Duration::from_secs(1);
/// Minimum interval between workload repair notifications to the same peer.
///
/// A notification only prioritizes an existing anti-entropy pass. Repeating it on every service
/// reconciliation tick adds RPC and sync work without improving eventual convergence.
const WORKLOAD_REPAIR_HINT_INTERVAL: Duration = Duration::from_secs(30);
/// Number of older service generations retained in compact progress storage per node.
///
/// Readiness only consumes the active generation, but retaining a small trailing window avoids
/// deleting progress that a rollout or stop workflow may still be observing while a new generation
/// starts. Rows older than this window are tombstoned locally and removed from the in-memory
/// aggregate so frequent service updates do not leave one durable progress row per generation.
const SERVICE_PROGRESS_RETAIN_GENERATIONS: u64 = 2;

/// Recheck a saved binding before committing a lease or restarting a task.
/// A GPU at the same PCI address can have different capabilities after recovery.
fn assigned_gpu_state<'a>(
    snapshot: &'a crate::scheduler::SchedulerSnapshot,
    task_id: Uuid,
    device_id: &str,
    request: &mantissa_client::gpu::GpuRequest,
) -> anyhow::Result<&'a crate::scheduler::GpuDeviceState> {
    // Inventory discovery and recovery both keep devices sorted by ID.
    let index = snapshot
        .gpu_devices
        .binary_search_by(|device| device.device_id.as_str().cmp(device_id))
        .map_err(|_| anyhow::anyhow!("task {task_id} references unknown GPU {device_id}"))?;
    let device = &snapshot.gpu_devices[index];
    anyhow::ensure!(
        device.capabilities.matches(request),
        "GPU {device_id} no longer meets the requirements for task {task_id}"
    );

    Ok(&device.state)
}

/// Failure observed while sending one best-effort workload repair hint.
#[derive(Debug)]
enum WorkloadRepairHintSendError {
    Rpc(capnp::Error),
    TimedOut,
}

/// Exact workload state reported by the node queried for local ownership.
#[derive(Clone, Debug)]
pub(crate) enum OwnedWorkloadStatus {
    Missing,
    Removed,
    NotOwned(Uuid),
    Status(Box<WorkloadStatus>),
}

/// Sends one workload repair hint without allowing a slow peer to block its caller indefinitely.
async fn send_workload_repair_hint(
    session: &cluster_session::Client,
    timeout_budget: Duration,
) -> Result<(), WorkloadRepairHintSendError> {
    match timeout(
        timeout_budget,
        session
            .notify_workload_rows_available_request()
            .send()
            .promise,
    )
    .await
    {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(error)) => Err(WorkloadRepairHintSendError::Rpc(error)),
        Err(_) => Err(WorkloadRepairHintSendError::TimedOut),
    }
}

/// Reserves one per-peer repair-hint interval without scanning unrelated peers.
fn reserve_workload_repair_hint(
    next_hints: &mut HashMap<Uuid, Instant>,
    peer_id: Uuid,
    now: Instant,
    interval: Duration,
) -> bool {
    if next_hints
        .get(&peer_id)
        .is_some_and(|next_allowed| *next_allowed > now)
    {
        return false;
    }

    next_hints.insert(peer_id, now + interval);
    true
}

/// Converts a UTC timestamp into a non-negative Unix millisecond value.
fn unix_ms(time: DateTime<Utc>) -> u64 {
    u64::try_from(time.timestamp_millis()).unwrap_or(0)
}

/// Sorts and deduplicates UUID lists before persisting them into control records.
fn sorted_unique_uuids(mut values: Vec<Uuid>) -> Vec<Uuid> {
    values.sort_unstable();
    values.dedup();
    values
}

/// Validates that one delegated shard start request is pinned to one service generation.
fn validate_service_shard_start_request(
    service_id: Uuid,
    service_epoch: u64,
    shard_index: usize,
    request: &WorkloadStartRequest,
) -> Result<(), anyhow::Error> {
    if request.id.is_none() {
        return Err(anyhow!(
            "service shard {shard_index} for service {service_id} contains a request without a deterministic task id"
        ));
    }
    if request.target_node.is_none() {
        return Err(anyhow!(
            "service shard {shard_index} for service {service_id} contains an unpinned request"
        ));
    }

    let Some(WorkloadOwner::ServiceReplica(metadata)) = request.owner.as_ref() else {
        return Err(anyhow!(
            "service shard {shard_index} for service {service_id} contains a non-service workload request"
        ));
    };
    if metadata.service_epoch != service_epoch {
        return Err(anyhow!(
            "service shard {shard_index} expected service epoch {service_epoch}, got {} for task {}",
            metadata.service_epoch,
            request.name
        ));
    }

    let actual_service_id = compute_service_id(&metadata.service_name);
    if actual_service_id != service_id {
        return Err(anyhow!(
            "service shard {shard_index} expected service {service_id}, got {actual_service_id} from task {}",
            request.name
        ));
    }

    Ok(())
}

/// Validates that an existing or newly-started row matches the delegated shard request.
fn validate_existing_service_shard_assignment(
    service_id: Uuid,
    service_epoch: u64,
    shard_index: usize,
    request: &WorkloadStartRequest,
    spec: &WorkloadSpec,
    require_target_node_match: bool,
) -> Result<(), anyhow::Error> {
    validate_service_shard_start_request(service_id, service_epoch, shard_index, request)?;
    let task_id = request
        .id
        .ok_or_else(|| anyhow!("service shard {shard_index} request is missing task id"))?;
    let target_node = request
        .target_node
        .ok_or_else(|| anyhow!("service shard {shard_index} request is missing target node"))?;

    if spec.id != task_id {
        return Err(anyhow!(
            "service shard {shard_index} expected task id {task_id}, got {}",
            spec.id
        ));
    }
    // The pinned target must be honored for rows produced by this start
    // attempt. For an already-existing deterministic service replica row, the
    // target in the request is only the latest placement proposal. The durable
    // row's identity/owner/execution fields are the idempotency contract.
    if require_target_node_match && spec.node_id != target_node {
        return Err(anyhow!(
            "service shard {shard_index} task {task_id} targets node {target_node}, but row is on {}",
            spec.node_id
        ));
    }
    if spec.owner != request.owner {
        return Err(anyhow!(
            "service shard {shard_index} task {task_id} has incompatible controller owner"
        ));
    }

    validate_existing_service_shard_execution(shard_index, request, spec)
}

/// Compares stable execution fields so a deterministic id cannot hide a changed request.
fn validate_existing_service_shard_execution(
    shard_index: usize,
    request: &WorkloadStartRequest,
    spec: &WorkloadSpec,
) -> Result<(), anyhow::Error> {
    let execution = &request.execution;
    let task_id = spec.id;
    let mismatched = spec.resolved_execution != execution.resolved_execution
        || spec.sandbox_policy != execution.sandbox_policy
        || spec.name != request.name
        || spec.image != execution.image
        || spec.command != execution.command
        || spec.tty != execution.tty
        || spec.cpu_millis != execution.cpu_millis
        || spec.memory_bytes != execution.memory_bytes
        || spec.gpu != execution.gpu
        || spec.execution_platform != request.execution_platform
        || spec.isolation_mode != request.isolation_mode
        || spec.isolation_profile.as_deref()
            != request.isolation_profile.as_deref().or_else(|| {
                crate::runtime::support::default_isolation_profile(
                    request.execution_platform,
                    request.isolation_mode,
                )
            })
        || spec.restart_policy != execution.restart_policy
        || spec.termination_grace_period_secs != execution.termination_grace_period_secs
        || spec.pre_stop_command != execution.pre_stop_command
        || spec.liveness != execution.liveness
        || spec.env != execution.env
        || spec.registry_auth != execution.registry_auth
        || spec.secret_files != execution.secret_files
        || spec.volumes != execution.volumes
        || spec.networks != execution.networks
        || spec.ports != execution.ports;

    if mismatched {
        return Err(anyhow!(
            "service shard {shard_index} task {task_id} already exists with different execution data"
        ));
    }

    if !request.gpu_device_ids.is_empty() && spec.gpu_device_ids != request.gpu_device_ids {
        return Err(anyhow!(
            "service shard {shard_index} task {task_id} already exists with different GPU device bindings"
        ));
    }
    if !request.slot_ids.is_empty() && spec.slot_ids != request.slot_ids {
        return Err(anyhow!(
            "service shard {shard_index} task {task_id} already exists with different slot bindings"
        ));
    }

    Ok(())
}

/// Buffered outbound gossip state for one workload id before it enters the shared gossip queue.
#[derive(Clone)]
struct DirtyWorkloadGossipRecord {
    definition: Option<WorkloadSpec>,
    latest: WorkloadEvent,
    remaining_rounds: usize,
}

impl DirtyWorkloadGossipRecord {
    /// Builds one dirty gossip record from the first workload event seen for a workload id.
    fn new(event: WorkloadEvent) -> Self {
        let definition = match &event {
            WorkloadEvent::UpsertSpec(spec) => Some((**spec).clone()),
            _ => None,
        };
        Self {
            definition,
            latest: event,
            remaining_rounds: WORKLOAD_GOSSIP_COVERAGE_ROUNDS,
        }
    }

    /// Merges one later workload event into the buffered outbound state for the same workload id.
    fn merge(&mut self, event: WorkloadEvent) {
        match &event {
            WorkloadEvent::Remove { .. } => {
                if should_replace_workload_event(&self.latest, &event) {
                    self.definition = None;
                    self.latest = event;
                }
            }
            WorkloadEvent::UpsertSpec(spec) => {
                if let Some(current) = self.definition.as_ref() {
                    let current = WorkloadEvent::UpsertSpec(Box::new(current.clone()));
                    if should_replace_workload_event(&current, &event) {
                        self.definition = Some((**spec).clone());
                    }
                } else {
                    self.definition = Some((**spec).clone());
                }

                if should_replace_workload_event(&self.latest, &event) {
                    self.latest = event;
                }
            }
            WorkloadEvent::UpsertStatus(_)
            | WorkloadEvent::UpsertAdmissionGroup(_)
            | WorkloadEvent::UpsertServiceProgress(_) => {
                if should_replace_workload_event(&self.latest, &event) {
                    self.latest = event;
                }
            }
        }
        self.remaining_rounds = WORKLOAD_GOSSIP_COVERAGE_ROUNDS;
    }

    /// Expands the buffered outbound state into the concrete events that should be flushed.
    fn events(&self) -> Vec<WorkloadEvent> {
        match &self.latest {
            WorkloadEvent::Remove { id, task_epoch } => vec![WorkloadEvent::Remove {
                id: *id,
                task_epoch: *task_epoch,
            }],
            WorkloadEvent::UpsertStatus(status) => {
                let mut events = Vec::with_capacity(2);
                if let Some(spec) = self.definition.as_ref() {
                    events.push(WorkloadEvent::UpsertSpec(Box::new(spec.clone())));
                }
                events.push(WorkloadEvent::UpsertStatus(status.clone()));
                events
            }
            WorkloadEvent::UpsertSpec(spec) => vec![WorkloadEvent::UpsertSpec(spec.clone())],
            WorkloadEvent::UpsertAdmissionGroup(record) => {
                vec![WorkloadEvent::UpsertAdmissionGroup(record.clone())]
            }
            WorkloadEvent::UpsertServiceProgress(record) => {
                vec![WorkloadEvent::UpsertServiceProgress(record.clone())]
            }
        }
    }

    /// Records one completed flush round and returns true when this logical update needs
    /// additional fanout rounds for cluster coverage.
    fn retain_after_flush(&mut self) -> bool {
        if self.remaining_rounds > 0 {
            self.remaining_rounds -= 1;
        }
        self.remaining_rounds > 0
    }
}

#[derive(Clone, Copy)]
struct LivenessProbeEntry {
    launch_attempt: u64,
    checked_at: Instant,
    consecutive_failures: u32,
}

#[derive(Clone)]
struct CachedWorkloadSpecEntry {
    // Store change clock captured when this decoded spec was materialized.
    change_clock: u64,
    // Fully decoded task snapshot reused until the backing store changes.
    spec: WorkloadSpec,
}

#[derive(Clone)]
struct CachedWorkloadValueIndex {
    // Store change clock captured when this decoded index was materialized.
    change_clock: u64,
    // Latest decoded workload values keyed by workload identifier.
    workload_values: Arc<HashMap<Uuid, WorkloadValue>>,
}

/// Last service-progress contribution recorded for one local workload event stream.
struct ServiceProgressTaskEntry {
    // Progress aggregate row currently holding this task's contribution.
    progress_id: Uuid,
    // Last lifecycle phase counted for this task.
    state: WorkloadPhase,
}

/// In-memory service progress aggregates for high-volume local lifecycle updates.
#[derive(Default)]
struct ServiceProgressTracker {
    // Last contribution by task id, used to move a task between lifecycle counters.
    tasks: HashMap<Uuid, ServiceProgressTaskEntry>,
    // Current compact progress rows keyed by stable progress id.
    records: HashMap<Uuid, ServiceGenerationProgressRecord>,
    // Highest generation seen for one service on one reporting node.
    latest_epochs: HashMap<(Uuid, Uuid), u64>,
}

/// Result of applying one local lifecycle event to the compact service progress tracker.
struct ServiceProgressTrackerUpdate {
    // New or changed compact progress row that should be persisted and replicated.
    record: Option<ServiceGenerationProgressRecord>,
    // Older compact progress rows that are now outside the retained generation window.
    stale_progress_ids: Vec<Uuid>,
}

/// Runtime loop cadence configuration for the workload manager reconciliation workers.
#[derive(Clone, Copy, Debug)]
pub struct WorkloadRuntimeConfig {
    pub repair_tick: Duration,
    pub reconcile_tick: Duration,
    pub runtime_event_debounce: Duration,
}

impl Default for WorkloadRuntimeConfig {
    /// Builds production defaults that balance reconciliation latency and background overhead.
    fn default() -> Self {
        Self {
            repair_tick: Duration::from_secs(5),
            reconcile_tick: Duration::from_secs(5),
            runtime_event_debounce: Duration::from_millis(500),
        }
    }
}

#[derive(Clone)]
struct WorkloadManagerCore {
    // Recheck local session ownership and cancellation immediately before guest start.
    agents: crate::agents::AgentRegistry,
    // Durable workload backing store used for upsert/remove/load operations.
    store: WorkloadStore,
    // Outbound gossip/event queue used to broadcast workload and volume changes.
    tx: Sender<Message>,
    // Inbound workload event stream consumed by the runtime loop.
    rx: Receiver<Message>,
    // Cluster registry used for peer metadata and scheduling/drain lookups.
    registry: Registry,
    // Service registry used to reserve public NodePort sockets during placement.
    service_registry: ServiceRegistry,
    // Distributed scheduler handle used for slot snapshots/reservations.
    scheduler: Rc<Scheduler>,
}

#[derive(Clone)]
struct WorkloadManagerRuntime {
    // Runtime registry used for create/start/stop/inspect/pull flows.
    runtime_set: RuntimeSet,
    database: Arc<mantissa_store::database::Database>,
    images: Arc<crate::images::ImageService>,
    // Node-local semaphore that bounds concurrent image pulls.
    pull_limiter: Arc<Semaphore>,
    // Runtime worker cadence configuration (repair/reconcile/debounce ticks).
    runtime_config: WorkloadRuntimeConfig,
}

#[derive(Clone)]
struct WorkloadManagerLocalState {
    sandbox_deadlines: Arc<Mutex<std::collections::BTreeSet<(u64, Uuid)>>>,
    // Monotonic daemon-lifetime gate that rejects workload starts after shutdown begins.
    shutdown_started: Arc<AtomicBool>,
    // Drains the narrow mount/create/start window before replicated-volume cleanup begins.
    local_launch_barrier: Arc<RwLock<()>>,
    workload_submissions: WorkloadSubmissions,
    // Best-effort mapping from workload id to the current backend-qualified runtime reference.
    local_instances: Arc<AsyncMutex<HashMap<Uuid, RuntimeInstanceRef>>>,
    // Per-workload decoded spec cache reused while the backing store stays unchanged.
    workload_spec_cache: Arc<Mutex<HashMap<Uuid, CachedWorkloadSpecEntry>>>,
    // Full workload-store snapshot reused across periodic scans until the store changes.
    workload_value_index: Arc<Mutex<Option<CachedWorkloadValueIndex>>>,
    // Compact service-progress aggregates updated from local lifecycle transitions.
    service_progress: Arc<AsyncMutex<ServiceProgressTracker>>,
    // Next time a best-effort workload repair hint may be sent to each peer.
    workload_repair_hint_after: Arc<Mutex<HashMap<Uuid, Instant>>>,
    // Per-workload liveness probe bookkeeping used by reconciliation.
    liveness_probes: Arc<AsyncMutex<HashMap<Uuid, LivenessProbeEntry>>>,
    // Stop deduplication guard so only one stop workflow runs per workload.
    inflight_stops: Arc<AsyncMutex<HashSet<Uuid>>>,
    // Reconcile deduplication guard so only one reconcile workflow runs per workload.
    inflight_reconciles: Arc<AsyncMutex<HashSet<Uuid>>>,
    // Recent retryable remote prepare failures used to deprioritize stale peers locally.
    remote_prepare_feedback: RemotePrepareFeedbackRegistry,
    // Combines updates for the same task and view before flushing them to the gossip queue.
    dirty_gossip_workloads:
        Arc<AsyncMutex<HashMap<(Uuid, ClusterViewId), DirtyWorkloadGossipRecord>>>,
    // Wake signal used by the runtime loop to flush dirty workload gossip promptly.
    dirty_gossip_notify: Arc<Notify>,
}

#[derive(Clone)]
struct WorkloadManagerSecrets {
    // Secret metadata/value source used to resolve workload secret references.
    secret_registry: SecretRegistry,
    // In-memory decryption keys used while resolving runtime secret material.
    secret_keyring: Arc<RwLock<SecretKeyring>>,
    // Root directory for deterministic per-workload secret staging.
    secret_runtime_root: PathBuf,
}

#[derive(Clone)]
struct WorkloadManagerNetworking {
    // Network registry handle for attachment state and network specs.
    network_registry: NetworkRegistry,
    // Optional controller handle used to realize local dataplane state before attachment.
    network_controller: Option<NetworkController>,
    // Runtime attachment provisioner responsible for endpoint setup/teardown.
    attachment_provisioner: Arc<dyn AttachmentProvisionerApi>,
    // Optional best-effort signal channel for forwarding refresh events.
    forwarding_events: Option<UnboundedSender<ForwardingEvent>>,
}

#[derive(Clone)]
struct WorkloadManagerVolumes {
    // Volume registry handle for spec/node-state reconciliation.
    volume_registry: VolumeRegistry,
    // Serializes first-consumer binding writes made by this node.
    binding_lock: Arc<AsyncMutex<()>>,
    // Weak storage handle so exported workload APIs cannot keep a stopped daemon alive.
    replicated: Option<Weak<dyn volumes::ReplicatedVolumeAccess>>,
    // Short-lived locks that protect local task consumer lists and last-user detach.
    mount_locks: volumes::MountLocks,
    // Local filesystem root for mounted node-local volume paths.
    local_volume_root: PathBuf,
    // Enables/disables local capacity enforcement for node-local volumes.
    enforce_local_volume_capacity: bool,
}

#[derive(Clone)]
pub struct WorkloadManager {
    // Stable local node identifier used for ownership checks and placements.
    local_node_id: Uuid,
    // Human-facing local node name persisted into workload/volume metadata.
    local_node_name: String,
    // Core persistence and message dependencies.
    core: WorkloadManagerCore,
    // Runtime backend and loop timing configuration.
    runtime: WorkloadManagerRuntime,
    // In-memory per-workload runtime tracking and in-flight guards.
    local_state: WorkloadManagerLocalState,
    // Secret resolution dependencies and staging root.
    secrets: WorkloadManagerSecrets,
    // Network registry/provisioning dependencies.
    networking: WorkloadManagerNetworking,
    // Volume registry and local capacity settings.
    volumes: WorkloadManagerVolumes,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadTrafficPublicationUpdate {
    NoAttachments,
    Unchanged,
    Updated,
}

/// Cached service replica metadata used to select autoscale policies before runtime inspection.
#[derive(Clone, Debug)]
pub(crate) struct LocalServiceReplica {
    pub service_id: Uuid,
    pub service_name: String,
    pub template_name: String,
    pub task_id: Uuid,
    pub cpu_requested_millis: u64,
    pub memory_requested_bytes: u64,
}

/// Runtime usage paired with its service replica and backend-qualified identity for CPU deltas.
#[derive(Clone, Debug)]
pub(crate) struct LocalServiceRuntimeUsageSample {
    pub replica: LocalServiceReplica,
    pub runtime: RuntimeInstanceRef,
    pub usage: RuntimeUsageSample,
}

/// Generic launch request consumed by the shared workload manager.
///
/// Tasks, service replicas, job attempts, and agent runs all reuse the same
/// execution shape, so the shared manager accepts one workload-oriented launch
/// request. The public `tasks` RPC keeps its task-shaped boundary and adapts
/// `TaskStartRequest` into this internal type before creating
/// `WorkloadKind::Task`.
#[derive(Clone)]
pub struct WorkloadStartRequest {
    /// Human-readable name for the resulting workload instance.
    pub name: String,
    /// Shared execution/runtime template describing how the workload should run.
    pub execution: ResolvedExecutionSpec,
    /// Execution platform requested by the caller.
    pub execution_platform: ExecutionPlatform,
    /// Isolation contract requested by the caller.
    pub isolation_mode: IsolationMode,
    /// Optional named isolation profile interpreted by the chosen platform/mode pair.
    pub isolation_profile: Option<String>,
    /// Optional concrete GPU device identifiers requested by the caller.
    pub gpu_device_ids: Vec<String>,
    /// Optional caller-selected durable workload id.
    pub id: Option<Uuid>,
    /// Optional scheduler slots already chosen by a higher-level controller.
    pub slot_ids: Vec<SlotId>,
    /// Optional exclusive controller owner for this workload row.
    pub owner: Option<WorkloadOwner>,
    /// Service-template backends this workload must see locally before target admission succeeds.
    pub dependency_requirements: Vec<NetworkServiceDependencyRequirement>,
    /// Service-only soft placement preferences applied before the generic strategy.
    pub service_placement_preferences: Vec<ServicePlacementPreference>,
    /// Placement hint used by the scheduler when a task must land on a specific node.
    pub target_node: Option<Uuid>,
}

/// Service-owned start batch delegated to one deterministic deployment shard coordinator.
///
/// The service owner uses this shape to move a bounded subset of pinned replica
/// starts to a replaceable coordinator. The coordinator must treat the request
/// idempotently because the owner may retry after an RPC timeout or a later
/// owner may reconstruct the same shard from replicated service state.
#[derive(Clone)]
pub(crate) struct ServiceShardAssignmentRequest {
    /// Node currently acting as the deterministic service generation owner.
    pub(crate) owner_node_id: Uuid,
    /// Node expected to coordinate this shard.
    pub(crate) coordinator_node_id: Uuid,
    /// Stable service identifier derived from the service name.
    pub(crate) service_id: Uuid,
    /// Service generation represented by every request in this shard.
    pub(crate) service_epoch: u64,
    /// Deterministic shard index inside the service generation.
    pub(crate) shard_index: usize,
    /// Pinned service-owned workload starts assigned to this shard.
    pub(crate) requests: Vec<WorkloadStartRequest>,
}

/// Coordinator-side service shard failure class preserved across the workload RPC.
///
/// Transport failures mean the owner does not know whether a coordinator saw
/// the request. These classes are different: they are returned only after the
/// coordinator accepted and attempted the shard, so the service owner can apply
/// the same lifecycle semantics it would use for a local scheduling result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceShardAssignmentFailureClass {
    Retryable,
    Capacity,
    Hard,
}

/// Typed remote service shard application failure returned by a coordinator.
#[derive(Debug, thiserror::Error)]
#[error("remote service shard coordinator failed: {message}")]
pub(crate) struct ServiceShardAssignmentFailure {
    class: ServiceShardAssignmentFailureClass,
    message: String,
}

impl ServiceShardAssignmentFailure {
    /// Builds one typed coordinator application failure received over RPC.
    pub(crate) fn new(
        class: ServiceShardAssignmentFailureClass,
        message: impl Into<String>,
    ) -> Self {
        Self {
            class,
            message: message.into(),
        }
    }

    /// Returns the coordinator-side failure class for service lifecycle decisions.
    pub(crate) fn class(&self) -> ServiceShardAssignmentFailureClass {
        self.class
    }
}

/// Retryable exhaustion of one workload start transaction.
///
/// This is not a scheduler verdict about the workload itself. It means the
/// start loop repeatedly hit mutable placement, reservation, or assignment
/// contention before it could complete. Service owners and shard coordinators
/// should retry later instead of treating this as a deterministic application
/// failure.
#[derive(Debug, thiserror::Error)]
#[error("failed to schedule workloads after {attempts} attempts")]
struct WorkloadStartAttemptsExhausted {
    attempts: usize,
}

impl WorkloadStartAttemptsExhausted {
    /// Builds one typed start-loop exhaustion error for lifecycle classification.
    fn new(attempts: usize) -> Self {
        Self { attempts }
    }
}

impl Deref for WorkloadStartRequest {
    type Target = ResolvedExecutionSpec;

    /// Exposes shared execution fields directly because this request is mostly execution data.
    fn deref(&self) -> &Self::Target {
        &self.execution
    }
}

#[derive(Clone)]
pub struct WorkloadManagerConfig {
    pub agents: crate::agents::AgentRegistry,
    pub store: WorkloadStore,
    pub database: Arc<mantissa_store::database::Database>,
    pub tx: Sender<Message>,
    pub rx: Receiver<Message>,
    pub local_node_id: Uuid,
    pub local_node_name: String,
    pub scheduler: Rc<Scheduler>,
    pub runtime_set: RuntimeSet,
    pub images: Option<Arc<crate::images::ImageService>>,
    pub registry: Registry,
    pub service_registry: ServiceRegistry,
    pub network_registry: NetworkRegistry,
    pub network_controller: Option<NetworkController>,
    pub volume_registry: VolumeRegistry,
    pub replicated_volume_runtime: Option<Arc<crate::volumes::replicated::ReplicatedVolumeRuntime>>,
    pub secret_registry: SecretRegistry,
    pub secret_keyring: Arc<RwLock<SecretKeyring>>,
    pub forwarding_events: Option<UnboundedSender<ForwardingEvent>>,
    pub attachment_override: Option<Arc<dyn AttachmentProvisionerApi>>,
    pub runtime_config: Option<WorkloadRuntimeConfig>,
    pub local_volume_root: PathBuf,
    pub enforce_local_volume_capacity: bool,
}

impl WorkloadManager {
    /// Wires the scheduler and node-local runtime records into workload reconciliation.
    pub fn new(config: WorkloadManagerConfig) -> Self {
        let WorkloadManagerConfig {
            agents,
            store,
            database,
            tx,
            rx,
            local_node_id,
            local_node_name,
            scheduler,
            runtime_set,
            images,
            registry,
            service_registry,
            network_registry,
            network_controller,
            volume_registry,
            replicated_volume_runtime,
            secret_registry,
            secret_keyring,
            forwarding_events,
            attachment_override,
            runtime_config,
            local_volume_root,
            enforce_local_volume_capacity,
        } = config;
        let secret_runtime_root = crate::runtime::oci::docker::secret_staging_root(local_node_id);

        let attachment_provisioner: Arc<dyn AttachmentProvisionerApi> = match attachment_override {
            Some(provisioner) => provisioner,
            None => {
                let provisioner = AttachmentProvisioner::new().unwrap_or_else(|err| {
                    warn!(
                        target: "network",
                        "failed to initialize attachment provisioner: {err}"
                    );
                    AttachmentProvisioner::unavailable()
                });
                Arc::new(provisioner)
            }
        };

        Self {
            local_node_id,
            local_node_name,
            core: WorkloadManagerCore {
                agents,
                store,
                tx,
                rx,
                registry,
                service_registry,
                scheduler,
            },
            runtime: WorkloadManagerRuntime {
                runtime_set,
                database,
                images: images.unwrap_or_else(|| {
                    let configuration = crate::config::global_config();

                    Arc::new(crate::images::ImageService::new(
                        configuration.images,
                        configuration.runtimes.microvm,
                        None,
                    ))
                }),
                pull_limiter: Arc::new(Semaphore::new(IMAGE_PULL_MAX_CONCURRENCY)),
                runtime_config: runtime_config.unwrap_or_default(),
            },
            local_state: WorkloadManagerLocalState {
                shutdown_started: Arc::new(AtomicBool::new(false)),
                local_launch_barrier: Arc::new(RwLock::new(())),
                workload_submissions: WorkloadSubmissions::default(),
                sandbox_deadlines: Default::default(),
                local_instances: Arc::new(AsyncMutex::new(HashMap::new())),
                workload_spec_cache: Arc::new(Mutex::new(HashMap::new())),
                workload_value_index: Arc::new(Mutex::new(None)),
                service_progress: Arc::new(AsyncMutex::new(ServiceProgressTracker::default())),
                workload_repair_hint_after: Arc::new(Mutex::new(HashMap::new())),
                liveness_probes: Arc::new(AsyncMutex::new(HashMap::new())),
                inflight_stops: Arc::new(AsyncMutex::new(HashSet::new())),
                inflight_reconciles: Arc::new(AsyncMutex::new(HashSet::new())),
                remote_prepare_feedback: RemotePrepareFeedbackRegistry::new(),
                dirty_gossip_workloads: Arc::new(AsyncMutex::new(HashMap::new())),
                dirty_gossip_notify: Arc::new(Notify::new()),
            },
            secrets: WorkloadManagerSecrets {
                secret_registry,
                secret_keyring,
                secret_runtime_root,
            },
            networking: WorkloadManagerNetworking {
                network_registry,
                network_controller,
                attachment_provisioner,
                forwarding_events,
            },
            volumes: WorkloadManagerVolumes {
                volume_registry,
                binding_lock: Arc::new(AsyncMutex::new(())),
                replicated: replicated_volume_runtime.map(|runtime| {
                    let runtime: Arc<dyn volumes::ReplicatedVolumeAccess> = runtime;
                    Arc::downgrade(&runtime)
                }),
                mount_locks: volumes::MountLocks::default(),
                local_volume_root,
                enforce_local_volume_capacity,
            },
        }
    }

    /// Closes workload admission and drains local runtime launches before storage cleanup starts.
    ///
    /// The flag closes new scheduling immediately. Waiting for the write side of the launch
    /// barrier then proves that no accepted launch can still create a replicated mount or runtime
    /// instance after this method returns. Stop and detach paths deliberately remain available.
    pub(crate) async fn begin_shutdown(&self) {
        self.local_state
            .shutdown_started
            .store(true, Ordering::Release);
        let _launches_drained = self.local_state.local_launch_barrier.write().await;
    }

    /// Lets the registry wait for submissions that could have read a retiring image.
    pub(crate) fn workload_submissions(&self) -> WorkloadSubmissions {
        self.local_state.workload_submissions.clone()
    }

    /// Tracks submissions before checking whether the local node can save new image references.
    pub(crate) fn begin_workload_submission(&self) -> anyhow::Result<TaskTrackerToken> {
        let submission = self.local_state.workload_submissions.begin();
        if self.core.registry.local_sync_in_progress()? {
            return Err(anyhow!(
                "this node is still syncing with the cluster and cannot accept new workloads"
            ));
        }

        Ok(submission)
    }

    /// Rejects new workload admission after this daemon has entered shutdown.
    fn ensure_workload_admission_open(&self) -> Result<(), anyhow::Error> {
        if self.local_state.shutdown_started.load(Ordering::Acquire) {
            return Err(anyhow!("workload manager is shutting down"));
        }
        Ok(())
    }

    /// Tells one peer to prioritize pulling workload rows from this node.
    ///
    /// The notification carries no row data. The authenticated receiver queues
    /// this node for its existing workload MST sync pass, so anti-entropy still
    /// validates and transfers the missing rows. Delivery is best effort because
    /// the deterministic workload repair sweep remains the convergence fallback.
    /// Only an existing session is used so this hint cannot start connection setup.
    pub(crate) async fn notify_workload_rows_available(&self, peer_id: Uuid) {
        if peer_id == self.local_node_id {
            return;
        }

        let now = Instant::now();
        {
            let mut next_hints = self.local_state.workload_repair_hint_after.lock();
            if !reserve_workload_repair_hint(
                &mut next_hints,
                peer_id,
                now,
                WORKLOAD_REPAIR_HINT_INTERVAL,
            ) {
                return;
            }
        }

        let session = match self.core.registry.cached_session_for(peer_id).await {
            Some(session) => session,
            None => {
                debug!(
                    target: "task",
                    peer = %peer_id,
                    "could not notify peer about available workload rows: no cached session"
                );
                return;
            }
        };

        match send_workload_repair_hint(&session, WORKLOAD_REPAIR_HINT_TIMEOUT).await {
            Ok(()) => {}
            Err(WorkloadRepairHintSendError::Rpc(error)) => debug!(
                target: "task",
                peer = %peer_id,
                "could not notify peer about available workload rows: {error}"
            ),
            Err(WorkloadRepairHintSendError::TimedOut) => debug!(
                target: "task",
                peer = %peer_id,
                timeout_ms = WORKLOAD_REPAIR_HINT_TIMEOUT.as_millis(),
                "timed out notifying peer about available workload rows"
            ),
        }
    }

    /// Claims a local in-flight marker so only one stop workflow executes per workload at a time.
    async fn try_begin_stop(&self, task_id: Uuid) -> Option<StopTaskGuard> {
        let mut guard = self.local_state.inflight_stops.lock().await;
        if guard.contains(&task_id) {
            return None;
        }
        guard.insert(task_id);
        Some(StopTaskGuard {
            task_id,
            inflight: self.local_state.inflight_stops.clone(),
        })
    }

    /// Claims a local in-flight marker so only one reconcile workflow executes per workload at a time.
    async fn try_begin_reconcile(&self, task_id: Uuid) -> Option<ReconcileTaskGuard> {
        let mut guard = self.local_state.inflight_reconciles.lock().await;
        if guard.contains(&task_id) {
            return None;
        }
        guard.insert(task_id);
        Some(ReconcileTaskGuard {
            task_id,
            inflight: self.local_state.inflight_reconciles.clone(),
        })
    }

    /// Returns true when the local node is under drain and this task belongs to a managed service.
    ///
    /// Drain-aware reconciliation uses this to suppress local relaunches so start-first
    /// replacements can move service replicas away without the drained node racing them.
    fn should_block_local_service_runtime(&self, spec: &WorkloadSpec) -> bool {
        spec.node_id == self.local_node_id
            && spec.service_owner().is_some()
            && self
                .core
                .registry
                .peer_scheduling(self.local_node_id)
                .map(|state| state.drain_requested)
                .unwrap_or(false)
    }

    /// Returns true when one inbound workload update is covered by a durable removal.
    async fn should_ignore_removed_task(
        &self,
        task_id: Uuid,
        task_epoch: u64,
    ) -> Result<bool, anyhow::Error> {
        let removed_through_epoch = self
            .core
            .store
            .get_snapshot(&UuidKey::from(task_id))
            .map_err(|error| anyhow!("task removal lookup failed: {error}"))?
            .and_then(|snapshot| select_removed_task_epoch(snapshot.as_slice()));
        Ok(removed_through_epoch.is_some_and(|removed| task_epoch <= removed))
    }

    /// Returns true when an inbound full task definition is covered by a durable removal.
    async fn should_ignore_removed_upsert(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<bool, anyhow::Error> {
        self.should_ignore_removed_task(spec.id, spec.task_epoch)
            .await
    }

    /// Returns true when an inbound compact task status is covered by a durable removal.
    async fn should_ignore_removed_status(
        &self,
        status: &WorkloadStatus,
    ) -> Result<bool, anyhow::Error> {
        self.should_ignore_removed_task(status.id, status.task_epoch)
            .await
    }

    #[allow(dead_code)]
    pub async fn start_workload(
        &self,
        name: impl Into<String>,
        image: impl Into<String>,
        command: Vec<String>,
        cpu_millis: u64,
        memory_bytes: u64,
        restart_policy: Option<WorkloadRestartPolicy>,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        let request = WorkloadStartRequest {
            name: name.into(),
            execution: ResolvedExecutionSpec {
                resolved_execution: None,
                sandbox_policy: None,
                image: image.into(),
                command,
                tty: false,
                cpu_millis,
                memory_bytes,
                gpu: Default::default(),
                restart_policy,
                termination_grace_period_secs: None,
                pre_stop_command: None,
                liveness: None,
                env: Vec::new(),
                registry_auth: None,
                secret_files: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                ports: Vec::new(),
                placement: Default::default(),
            },
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: IsolationMode::Standard,
            isolation_profile: None,
            gpu_device_ids: Vec::new(),
            id: None,
            slot_ids: Vec::new(),
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
        };

        let mut specs = self.start_workloads_batch(vec![request]).await?;
        specs
            .pop()
            .ok_or_else(|| anyhow!("batch start returned no workload spec"))
    }

    /// Starts one workload batch using the default transient scheduling retry policy for the caller.
    pub async fn start_workloads_batch(
        &self,
        mut requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let _submission = self.resolve_new_workloads(&mut requests).await?;

        self.start_workloads_batch_with_scheduling_retry_limit(requests, None)
            .await
    }

    /// Controllers reuse accepted image choices instead of resolving each replica's tag again.
    pub(crate) async fn start_accepted_workloads_batch(
        &self,
        requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        self.start_workloads_batch_with_scheduling_retry_limit(requests, None)
            .await
    }

    /// Accepts image access before a controller revision or standalone workload is persisted.
    pub(crate) async fn resolve_execution<N>(
        &self,
        execution: &mut crate::workload::types::ExecutionSpec<N>,
        target: impl Into<crate::images::ImageTarget>,
    ) -> anyhow::Result<()> {
        crate::workload::types::validate_execution_resource_request(
            "image submission",
            execution.cpu_millis,
            execution.memory_bytes,
        )?;

        let credentials = if self.runtime.images.requires_resolution() {
            self.resolve_registry_auth(execution.registry_auth.as_ref(), &execution.image)
                .await?
        } else {
            None
        };

        self.runtime
            .images
            .resolve_new(execution, target, credentials)
            .await?;

        Ok(())
    }

    /// Resolves public start requests and tracks them until their workload rows are saved.
    async fn resolve_new_workloads(
        &self,
        requests: &mut [WorkloadStartRequest],
    ) -> anyhow::Result<TaskTrackerToken> {
        self.ensure_workload_admission_open()?;

        let submission = self.begin_workload_submission()?;
        for request in requests {
            self.resolve_execution(&mut request.execution, request.execution_platform)
                .await?;
        }

        Ok(submission)
    }

    /// Rejects incomplete saved revisions rather than resolving a mutable tag during controller retry.
    fn ensure_accepted_images(&self, requests: &[WorkloadStartRequest]) -> anyhow::Result<()> {
        if self.runtime.images.requires_resolution() {
            for request in requests {
                request
                    .resolved_execution
                    .as_ref()
                    .ok_or_else(|| {
                        anyhow!("accepted workload is missing its immutable image choices")
                    })?
                    .validate(request.execution_platform == ExecutionPlatform::MicroVm)?;
            }
        }

        Ok(())
    }

    /// Returns true when host-port placement is blocked by an incomplete remote scheduler view.
    fn host_port_blocked_waiting_for_scheduler_view(
        &self,
        err: &anyhow::Error,
        intents: &[planner::StartIntent],
    ) -> bool {
        if !workload_start_error_contains_host_ports_blocked(err) {
            return false;
        }
        if !intents.iter().any(|intent| !intent.ports.is_empty())
            || intents.iter().any(|intent| intent.target_node.is_some())
        {
            return false;
        }

        let observed_digests = match self.core.scheduler.observed_scheduler_digests() {
            Ok(digests) => digests
                .into_iter()
                .map(|observed| observed.digest.node_id)
                .collect::<HashSet<_>>(),
            Err(err) => {
                debug!(
                    target: "task",
                    "unable to inspect remote scheduler digests after host-port block: {err}"
                );
                return false;
            }
        };
        let known_peers = match self.core.registry.known_peers() {
            Ok(peers) => peers,
            Err(err) => {
                debug!(
                    target: "task",
                    "unable to inspect known peers after host-port block: {err}"
                );
                return false;
            }
        };
        let health_snapshot = self.core.registry.health_monitor().snapshot();

        known_peers.into_iter().any(|peer_id| {
            peer_id != self.local_node_id
                && self.core.registry.peer_schedulable(peer_id)
                && !matches!(health_snapshot.get(&peer_id), Some(HealthStatus::Down))
                && !observed_digests.contains(&peer_id)
        })
    }

    /// Starts one controller-owned workload group using the requested admission contract.
    pub async fn start_workloads_with_admission_policy(
        &self,
        admission_policy: WorkloadAdmissionPolicy,
        group_id: Uuid,
        mut requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let _submission = self.resolve_new_workloads(&mut requests).await?;

        self.start_accepted_workloads_with_admission_policy(admission_policy, group_id, requests)
            .await
    }

    /// Keeps saved image authorization unchanged while controller attempts retry group admission.
    pub(crate) async fn start_accepted_workloads_with_admission_policy(
        &self,
        admission_policy: WorkloadAdmissionPolicy,
        group_id: Uuid,
        requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        match admission_policy.mode {
            WorkloadAdmissionMode::Incremental => {
                self.start_accepted_workloads_batch(requests).await
            }
            WorkloadAdmissionMode::Gang => {
                self.start_accepted_workloads_gang(group_id, requests).await
            }
        }
    }

    /// Coordinates one deterministic service deployment shard on this node.
    ///
    /// A shard coordinator runs the same pinned workload start path that the
    /// generation owner would run directly, but it first checks for matching
    /// durable rows by deterministic workload id. That makes owner retry and
    /// coordinator reassignment safe: already-created rows are returned in
    /// request order instead of being scheduled a second time.
    pub(crate) async fn coordinate_service_shard_assignments(
        &self,
        request: ServiceShardAssignmentRequest,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let ServiceShardAssignmentRequest {
            owner_node_id: _,
            coordinator_node_id,
            service_id,
            service_epoch,
            shard_index,
            requests,
        } = request;

        if coordinator_node_id != self.local_node_id {
            return Err(anyhow!(
                "service shard {shard_index} for service {service_id} targets coordinator {coordinator_node_id}, but local node is {}",
                self.local_node_id
            ));
        }

        if requests.is_empty() {
            return Ok(Vec::new());
        }

        let mut ordered: Vec<Option<WorkloadSpec>> = vec![None; requests.len()];
        let mut missing = Vec::new();

        for (index, launch_request) in requests.into_iter().enumerate() {
            validate_service_shard_start_request(
                service_id,
                service_epoch,
                shard_index,
                &launch_request,
            )?;
            let task_id = launch_request
                .id
                .ok_or_else(|| anyhow!("service shard {shard_index} request is missing task id"))?;

            match self.try_load_spec(task_id).await.with_context(|| {
                format!(
                    "failed to load task {task_id} while coordinating service shard {shard_index} for service {service_id}"
                )
            })? {
                Some(existing) => {
                    validate_existing_service_shard_assignment(
                        service_id,
                        service_epoch,
                        shard_index,
                        &launch_request,
                        &existing,
                        false,
                    )?;
                    ordered[index] = Some(existing);
                }
                None => missing.push((index, launch_request)),
            }
        }

        if !missing.is_empty() {
            let missing_requests = missing
                .iter()
                .map(|(_, request)| request.clone())
                .collect::<Vec<_>>();
            let started = self
                .start_accepted_workloads_batch(missing_requests)
                .await?;
            if started.len() != missing.len() {
                return Err(anyhow!(
                    "service shard {shard_index} for service {service_id} returned {} started rows for {} missing requests",
                    started.len(),
                    missing.len()
                ));
            }

            for ((index, launch_request), spec) in missing.into_iter().zip(started) {
                validate_existing_service_shard_assignment(
                    service_id,
                    service_epoch,
                    shard_index,
                    &launch_request,
                    &spec,
                    true,
                )?;
                ordered[index] = Some(spec);
            }
        }

        ordered
            .into_iter()
            .enumerate()
            .map(|(index, spec)| {
                spec.ok_or_else(|| {
                    anyhow!(
                        "service shard {shard_index} for service {service_id} did not produce row {index}"
                    )
                })
            })
            .collect()
    }

    /// Starts one workload group with a strict admission barrier before any row is runnable.
    pub async fn start_workloads_gang(
        &self,
        scope_id: Uuid,
        mut requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let _submission = self.resolve_new_workloads(&mut requests).await?;

        self.start_accepted_workloads_gang(scope_id, requests).await
    }

    /// Applies strict group admission to immutable executions already accepted by their controller.
    async fn start_accepted_workloads_gang(
        &self,
        scope_id: Uuid,
        requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }

        self.ensure_accepted_images(&requests)?;
        self.ensure_workload_admission_open()?;
        self.ensure_secret_dependencies(&requests)?;

        let mut intents = Self::build_start_intents(requests)?;
        self.apply_volume_locality_to_intents(&mut intents).await?;
        self.ensure_gang_volume_bindings_ready(&intents)?;

        let mut attempt = 0usize;
        let lease_ttl_ms = DEFAULT_PREPARED_LEASE_TTL_MS;
        let request_summary = format_gang_request_summary(&intents);
        let mut last_retry_error: Option<anyhow::Error> = None;

        while attempt < WORKLOAD_START_MAX_ATTEMPTS {
            let view = self.core.registry.cluster_view().active_view();
            let assignment = match self.compute_assignment(&intents).await {
                Ok(assignment) => assignment,
                Err(err) => return Err(gang_planning_error(err, &request_summary)),
            };

            self.bind_assignment_volumes(&assignment, &intents)
                .await
                .context("failed to validate local volumes for gang workload group")?;
            self.ensure_replicated_volumes_ready(&intents)
                .await
                .context("replicated volumes are not ready for gang workload group")?;

            attempt += 1;
            let remote_peer_count = assignment
                .remote
                .iter()
                .map(|plan| plan.peer_id)
                .collect::<HashSet<_>>()
                .len();
            crate::observability::metrics::record_workload_assignment_plan(
                "gang",
                assignment.local.len(),
                assignment.remote.len(),
                remote_peer_count,
            );

            let local_version = assignment.local_version;
            let mut local_plans = assignment.local;
            let remote_plans = assignment.remote;

            if let Err(err) = self.ensure_remote_secret_availability(&remote_plans).await {
                debug!(
                    target: "task",
                    "remote secrets unavailable for gang scope {scope_id} on attempt {attempt}: {err}"
                );
                last_retry_error = Some(err.context(format!(
                    "remote secrets are unavailable during gang reservation prepare ({request_summary})"
                )));
                sleep(REMOTE_SECRET_RETRY_DELAY).await;
                continue;
            }

            let attempt_id = Uuid::new_v4();
            let workload_ids = intents.iter().map(|intent| intent.id).collect::<Vec<_>>();
            let mut target_node_ids = remote_plans
                .iter()
                .map(|plan| plan.peer_id)
                .collect::<Vec<_>>();
            if !local_plans.is_empty() {
                target_node_ids.push(self.local_node_id);
            }
            let admission_record = self
                .prepare_admission_group_record(
                    scope_id,
                    attempt_id,
                    workload_ids,
                    target_node_ids,
                    lease_ttl_ms,
                )
                .await?;

            let prepared_local = match self
                .prepare_local_lease_group(attempt_id, &local_plans, local_version, lease_ttl_ms)
                .await
            {
                Ok(prepared) => prepared,
                Err(ExecutionError::Retry(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "local lease prepare conflicted before gang commit",
                    )
                    .await;
                    self.abort_local_lease_group(attempt_id).await;
                    debug!(
                        target: "task",
                        "local gang prepare conflicted for admission attempt {attempt_id} on attempt {attempt}: {err}"
                    );
                    last_retry_error = Some(gang_retry_error(
                        "local lease prepare",
                        err,
                        &request_summary,
                    ));
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "local lease prepare failed before gang commit",
                    )
                    .await;
                    self.abort_local_lease_group(attempt_id).await;
                    return Err(err);
                }
            };

            let (mut remote_reservations, prepared_remote_plans) = match self
                .prepare_remote_lease_group(attempt_id, &remote_plans, lease_ttl_ms)
                .await
            {
                Ok(prepared) => prepared,
                Err(ExecutionError::Retry(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "remote lease prepare conflicted before gang commit",
                    )
                    .await;
                    self.abort_local_lease_group(attempt_id).await;
                    debug!(
                        target: "task",
                        "remote gang prepare conflicted for admission attempt {attempt_id} on attempt {attempt}: {err}"
                    );
                    last_retry_error = Some(gang_retry_error(
                        "remote lease prepare",
                        err,
                        &request_summary,
                    ));
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "remote lease prepare failed before gang commit",
                    )
                    .await;
                    self.abort_local_lease_group(attempt_id).await;
                    return Err(err);
                }
            };

            let remote_specs = match self
                .materialize_remote_specs_with_admission(
                    view,
                    &prepared_remote_plans,
                    Some(attempt_id),
                    WorkloadAdmissionState::PendingGroup,
                )
                .await
            {
                Ok(specs) => specs,
                Err(ExecutionError::Retry(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "remote workload materialization conflicted before gang commit",
                    )
                    .await;
                    self.abort_remote_lease_groups(attempt_id, &remote_reservations)
                        .await;
                    self.abort_local_lease_group(attempt_id).await;
                    remote_reservations.clear();
                    debug!(
                        target: "task",
                        "remote gang materialization conflicted for admission attempt {attempt_id} on attempt {attempt}: {err}"
                    );
                    last_retry_error = Some(err.context(format!(
                        "remote workload rows changed during gang reservation materialization ({request_summary})"
                    )));
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "remote workload materialization failed before gang commit",
                    )
                    .await;
                    self.abort_remote_lease_groups(attempt_id, &remote_reservations)
                        .await;
                    self.abort_local_lease_group(attempt_id).await;
                    remote_reservations.clear();
                    return Err(err);
                }
            };

            let local_pending_specs = match self
                .persist_pending_batch_with_admission(
                    &local_plans,
                    Some(attempt_id),
                    WorkloadAdmissionState::PendingGroup,
                )
                .await
            {
                Ok(specs) => specs,
                Err(err) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "local workload materialization failed before gang commit",
                    )
                    .await;
                    self.remove_group_specs(remote_specs.iter().map(|(_, spec)| spec))
                        .await;
                    self.abort_remote_lease_groups(attempt_id, &remote_reservations)
                        .await;
                    self.abort_local_lease_group(attempt_id).await;
                    remote_reservations.clear();
                    return Err(err);
                }
            };

            if let Err(err) = self
                .commit_remote_lease_groups(attempt_id, &remote_reservations)
                .await
            {
                self.abort_admission_group_record(
                    &admission_record,
                    "remote lease commit failed before gang commit decision",
                )
                .await;
                self.remove_group_specs(remote_specs.iter().map(|(_, spec)| spec))
                    .await;
                self.remove_group_specs(local_pending_specs.iter()).await;
                self.abort_remote_lease_groups(attempt_id, &remote_reservations)
                    .await;
                self.abort_local_lease_group(attempt_id).await;
                remote_reservations.clear();
                return match err {
                    ExecutionError::Retry(err) | ExecutionError::Fatal(err) => Err(err),
                };
            }

            if let Err(err) = self
                .commit_local_lease_group(attempt_id, &prepared_local)
                .await
            {
                self.abort_admission_group_record(
                    &admission_record,
                    "local lease commit failed before gang commit decision",
                )
                .await;
                self.remove_group_specs(remote_specs.iter().map(|(_, spec)| spec))
                    .await;
                self.remove_group_specs(local_pending_specs.iter()).await;
                self.abort_remote_lease_groups(attempt_id, &remote_reservations)
                    .await;
                self.abort_local_lease_group(attempt_id).await;
                remote_reservations.clear();
                return match err {
                    ExecutionError::Retry(err) | ExecutionError::Fatal(err) => Err(err),
                };
            }

            let committed_admission_record = match self
                .advance_admission_group_record(
                    &admission_record,
                    WorkloadAdmissionGroupPhase::CommitDecided,
                    None,
                    Some(view),
                )
                .await
            {
                Ok(record) => record,
                Err(err) => {
                    self.abort_admission_group_record(
                        &admission_record,
                        "failed to persist gang commit decision after scheduler commit",
                    )
                    .await;
                    self.rollback_committed_gang_group(
                        attempt_id,
                        &remote_reservations,
                        &remote_specs,
                        &local_pending_specs,
                    )
                    .await;
                    remote_reservations.clear();
                    return Err(err
                        .context("failed to persist gang commit decision after scheduler commit"));
                }
            };

            let mut committed_remote_specs = remote_specs;
            if let Err(err) = self
                .mark_group_specs_committed(view, &mut committed_remote_specs)
                .await
            {
                self.abort_admission_group_record(
                    &committed_admission_record,
                    "failed to publish remote gang workload rows after commit decision",
                )
                .await;
                self.rollback_committed_gang_group(
                    attempt_id,
                    &remote_reservations,
                    &committed_remote_specs,
                    &local_pending_specs,
                )
                .await;
                remote_reservations.clear();
                return Err(err);
            }
            let local_plan_indexes = local_plans
                .iter()
                .map(|plan| (plan.id, plan.index))
                .collect::<HashMap<_, _>>();
            let mut committed_local_specs = Vec::with_capacity(local_pending_specs.len());
            for spec in &local_pending_specs {
                let Some(index) = local_plan_indexes.get(&spec.id).copied() else {
                    let err = anyhow!(
                        "missing local gang plan index for pending workload {}",
                        spec.id
                    );
                    self.abort_admission_group_record(
                        &committed_admission_record,
                        "failed to build local gang workload publication after commit decision",
                    )
                    .await;
                    self.rollback_committed_gang_group(
                        attempt_id,
                        &remote_reservations,
                        &committed_remote_specs,
                        &local_pending_specs,
                    )
                    .await;
                    remote_reservations.clear();
                    return Err(err);
                };
                committed_local_specs.push((index, spec.clone()));
            }
            if let Err(err) = self
                .mark_group_specs_committed(view, &mut committed_local_specs)
                .await
            {
                self.abort_admission_group_record(
                    &committed_admission_record,
                    "failed to publish local gang workload rows after commit decision",
                )
                .await;
                self.rollback_committed_gang_group(
                    attempt_id,
                    &remote_reservations,
                    &committed_remote_specs,
                    &local_pending_specs,
                )
                .await;
                remote_reservations.clear();
                return Err(err);
            }

            match self
                .start_local_group_instances(
                    attempt_id,
                    &mut local_plans,
                    &committed_admission_record,
                )
                .await
            {
                Ok(local_specs) => {
                    remote_reservations.clear();
                    let mut ordered: Vec<Option<WorkloadSpec>> = vec![None; intents.len()];

                    for (idx, spec) in committed_remote_specs.into_iter().chain(local_specs) {
                        ordered[idx] = Some(spec);
                    }

                    let specs: Vec<WorkloadSpec> = ordered
                        .into_iter()
                        .map(|spec| {
                            spec.ok_or_else(|| anyhow!("missing workload spec after gang start"))
                        })
                        .collect::<Result<_, _>>()?;

                    if let Err(err) = self
                        .advance_admission_group_record(
                            &committed_admission_record,
                            WorkloadAdmissionGroupPhase::Completed,
                            None,
                            Some(view),
                        )
                        .await
                    {
                        warn!(
                            target: "task",
                            group = %attempt_id,
                            "failed to mark gang admission group completed after successful start: {err}"
                        );
                    }

                    return Ok(specs);
                }
                Err(err) => {
                    debug!(
                        target: "task",
                        "local gang execution failed after admission attempt {attempt_id} commit; rolling back remote tasks: {err}"
                    );
                    self.abort_admission_group_record(
                        &committed_admission_record,
                        "local gang execution failed after commit decision",
                    )
                    .await;
                    self.rollback_committed_gang_group(
                        attempt_id,
                        &remote_reservations,
                        &committed_remote_specs,
                        &local_pending_specs,
                    )
                    .await;
                    remote_reservations.clear();
                    return Err(err);
                }
            }
        }

        Err(final_gang_retry_error(
            WORKLOAD_START_MAX_ATTEMPTS,
            &request_summary,
            last_retry_error,
        ))
    }

    /// Removes pending group specs during a pre-commit admission rollback.
    async fn remove_group_specs<'a, I>(&self, specs: I)
    where
        I: IntoIterator<Item = &'a WorkloadSpec>,
    {
        for spec in specs {
            if let Err(err) = self
                .remove_spec_through_epoch(spec.id, spec.task_epoch)
                .await
            {
                warn!(
                    target: "task",
                    "failed to remove pending group workload {} during rollback: {err}",
                    spec.id
                );
            }
        }
    }

    /// Rolls back a group after scheduler commit when workload publication or local launch fails.
    async fn rollback_committed_gang_group(
        &self,
        group_id: Uuid,
        remote_reservations: &HashMap<Uuid, RemoteGroupReservation>,
        remote_specs: &[(usize, WorkloadSpec)],
        local_specs: &[WorkloadSpec],
    ) {
        self.signal_remote_stop(remote_specs).await;
        self.abort_remote_lease_groups(group_id, remote_reservations)
            .await;
        self.abort_local_lease_group(group_id).await;
        self.remove_group_specs(remote_specs.iter().map(|(_, spec)| spec))
            .await;
        self.remove_group_specs(local_specs.iter()).await;
    }

    /// Publishes committed group rows only in the view that prepared their reservations.
    async fn mark_group_specs_committed(
        &self,
        view: ClusterViewId,
        specs: &mut [(usize, WorkloadSpec)],
    ) -> Result<(), anyhow::Error> {
        for (_, spec) in specs.iter_mut() {
            spec.admission_state = WorkloadAdmissionState::GroupCommitted;
            spec.lease_id = None;
            spec.lease_coordinator_node_id = None;
            spec.updated_at = Utc::now().to_rfc3339();
        }

        let committed: Vec<WorkloadSpec> = specs.iter().map(|(_, spec)| spec.clone()).collect();
        self.persist_specs_batch_in_view(&committed, Some(view))
            .await
            .context("failed to mark gang workload specs committed")?;

        for spec in committed {
            if self.core.registry.cluster_view().active_view() != view {
                break;
            }
            if let Err(err) = self
                .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
                .await
            {
                warn!(
                    target: "task",
                    "failed to record committed group workload gossip for {}: {err}",
                    spec.name
                );
            }
        }

        Ok(())
    }

    /// Saves and publishes a gang decision under the view that prepared its reservations.
    async fn persist_admission_group_record(
        &self,
        record: &WorkloadAdmissionGroupRecord,
        view: Option<ClusterViewId>,
    ) -> Result<(), anyhow::Error> {
        self.persist_workload_record_in_view(
            record.id,
            WorkloadStoreValue::from(record.clone()),
            view,
        )
        .await?;

        if view.is_some_and(|view| view != self.core.registry.cluster_view().active_view()) {
            return Ok(());
        }

        if let Err(err) = self
            .enqueue_gossip_best_effort(WorkloadEvent::UpsertAdmissionGroup(Box::new(
                record.clone(),
            )))
            .await
        {
            warn!(
                target: "task",
                group = %record.id,
                phase = ?record.phase,
                "failed to enqueue admission group gossip: {err}"
            );
        }

        Ok(())
    }

    /// Loads the selected admission group decision record for one group attempt.
    async fn load_admission_group_record(
        &self,
        group_id: Uuid,
    ) -> Result<Option<WorkloadAdmissionGroupRecord>, anyhow::Error> {
        let key = UuidKey::from(group_id);
        let snapshot = self
            .core
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow!("admission group lookup failed: {e}"))?;
        Ok(snapshot.and_then(|values| select_best_admission_group_record(values.as_slice())))
    }

    /// Loads every selected admission group decision record currently retained locally.
    async fn load_admission_group_records(
        &self,
    ) -> Result<Vec<WorkloadAdmissionGroupRecord>, anyhow::Error> {
        let (entries, _) = self
            .core
            .store
            .load_all()
            .map_err(|e| anyhow!("workload store load_all failed: {e}"))?;
        let mut records = Vec::new();
        for (_, snapshot) in entries {
            if let Some(record) = select_best_admission_group_record(snapshot.as_slice()) {
                records.push(record);
            }
        }
        Ok(records)
    }

    /// Builds and persists the preparing record for one concrete gang admission attempt.
    async fn prepare_admission_group_record(
        &self,
        scope_id: Uuid,
        attempt_id: Uuid,
        workload_ids: Vec<Uuid>,
        target_node_ids: Vec<Uuid>,
        lease_ttl_ms: u64,
    ) -> Result<WorkloadAdmissionGroupRecord, anyhow::Error> {
        let now = Utc::now();
        let lease_expires_at_unix_ms = unix_ms(now).saturating_add(lease_ttl_ms);
        let record = WorkloadAdmissionGroupRecord {
            id: attempt_id,
            scope_id,
            coordinator_node_id: self.local_node_id,
            target_node_ids: sorted_unique_uuids(target_node_ids),
            workload_count: workload_ids.len() as u64,
            workload_ids: sorted_unique_uuids(workload_ids),
            lease_expires_at_unix_ms,
            phase: WorkloadAdmissionGroupPhase::Preparing,
            reason: None,
            created_at: now.to_rfc3339(),
            updated_at: now.to_rfc3339(),
        };
        self.persist_admission_group_record(&record, None).await?;
        Ok(record)
    }

    /// Advances a group admission record to a durable phase without mutating its membership.
    async fn advance_admission_group_record(
        &self,
        record: &WorkloadAdmissionGroupRecord,
        phase: WorkloadAdmissionGroupPhase,
        reason: Option<String>,
        view: Option<ClusterViewId>,
    ) -> Result<WorkloadAdmissionGroupRecord, anyhow::Error> {
        let mut next = record.clone();
        next.phase = phase;
        next.reason = reason.filter(|value| !value.trim().is_empty());
        next.updated_at = Utc::now().to_rfc3339();
        self.persist_admission_group_record(&next, view).await?;
        Ok(next)
    }

    /// Records an abort decision for one known admission attempt.
    async fn abort_admission_group_record(
        &self,
        record: &WorkloadAdmissionGroupRecord,
        reason: impl Into<String>,
    ) -> WorkloadAdmissionGroupRecord {
        match self
            .advance_admission_group_record(
                record,
                WorkloadAdmissionGroupPhase::AbortDecided,
                Some(reason.into()),
                None,
            )
            .await
        {
            Ok(next) => next,
            Err(err) => {
                warn!(
                    target: "task",
                    group = %record.id,
                    "failed to persist admission group abort decision: {err}"
                );
                record.clone()
            }
        }
    }

    /// Returns true when a spec belongs to a group that can be adopted by the local runtime.
    async fn admission_group_allows_adoption(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<bool, anyhow::Error> {
        let Some(group_id) = spec.admission_group_id else {
            return Ok(true);
        };
        let Some(record) = self.load_admission_group_record(group_id).await? else {
            return Ok(false);
        };
        Ok(record.phase.allows_adoption())
    }

    /// Starts one workload batch while allowing higher layers to clamp scheduling retries.
    ///
    /// Service rollout ownership already retries failed generations at the controller layer. Those
    /// callers can pass a small override so one stale scheduling view does not monopolize the
    /// in-flight generation slot for nearly a minute before reconciliation gets another attempt.
    pub(crate) async fn start_workloads_batch_with_scheduling_retry_limit(
        &self,
        requests: Vec<WorkloadStartRequest>,
        scheduling_retry_max_attempts_override: Option<usize>,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        if requests.is_empty() {
            return Ok(Vec::new());
        }

        self.ensure_accepted_images(&requests)?;
        self.ensure_workload_admission_open()?;
        self.ensure_secret_dependencies(&requests)?;

        let mut intents = Self::build_start_intents(requests)?;
        self.apply_volume_locality_to_intents(&mut intents).await?;

        let mut attempt = 0usize;
        let mut scheduling_retry_attempts = 0usize;
        let mut volume_wait_attempts = 0usize;
        let scheduling_retry_max_attempts = scheduling_retry_max_attempts_override
            .unwrap_or_else(|| scheduling_retry_max_attempts_for_intents(&intents));

        while attempt < WORKLOAD_START_MAX_ATTEMPTS {
            let view = self.core.registry.cluster_view().active_view();
            let assignment = match self.compute_assignment(&intents).await {
                Ok(plan) => {
                    scheduling_retry_attempts = 0;
                    plan
                }
                Err(err) => {
                    if is_retryable_scheduling_error(&err)
                        || self.host_port_blocked_waiting_for_scheduler_view(&err, &intents)
                    {
                        scheduling_retry_attempts += 1;
                        if scheduling_retry_attempts >= scheduling_retry_max_attempts {
                            return Err(err.context("failed to compute scheduling plan"));
                        }
                        let backoff = scheduling_retry_backoff(scheduling_retry_attempts);
                        debug!(
                            target: "task",
                            "scheduling blocked on transient prerequisites (attempt {scheduling_retry_attempts}); retrying in {backoff:?}: {err}"
                        );
                        sleep(backoff).await;
                        continue;
                    }
                    return Err(err.context("failed to compute scheduling plan"));
                }
            };

            let bound_new_volumes = self
                .bind_assignment_volumes(&assignment, &intents)
                .await
                .context("failed to bind local volumes for task batch")?;
            if bound_new_volumes {
                self.apply_volume_locality_to_intents(&mut intents).await?;
                continue;
            }

            let volume_change = self.volumes.volume_registry.change_version();
            if let Err(err) = self.ensure_replicated_volumes_ready(&intents).await {
                volume_wait_attempts += 1;
                if volume_wait_attempts >= scheduling_retry_max_attempts {
                    return Err(err.context("replicated volumes did not become ready"));
                }
                let backoff = scheduling_retry_backoff(volume_wait_attempts);
                debug!(
                    target: "task",
                    "replicated volumes are not ready; waiting up to {backoff:?}: {err}"
                );
                tokio::select! {
                    _ = self.volumes.volume_registry.wait_for_change(volume_change) => {}
                    _ = sleep(backoff) => {}
                }
                continue;
            }
            volume_wait_attempts = 0;

            attempt += 1;
            let remote_peer_count = assignment
                .remote
                .iter()
                .map(|plan| plan.peer_id)
                .collect::<HashSet<_>>()
                .len();
            crate::observability::metrics::record_workload_assignment_plan(
                "incremental",
                assignment.local.len(),
                assignment.remote.len(),
                remote_peer_count,
            );

            let local_version = assignment.local_version;
            let mut local_plans = assignment.local;
            let remote_plans = assignment.remote;

            let mut reserved_remote: HashMap<Uuid, RemoteReservation> = HashMap::new();

            if let Err(err) = self.ensure_remote_secret_availability(&remote_plans).await {
                debug!(
                    target: "task",
                    "remote secrets unavailable on attempt {attempt}: {err}"
                );
                sleep(REMOTE_SECRET_RETRY_DELAY).await;
                continue;
            }

            match self
                .reserve_local_resources(&local_plans, local_version)
                .await
            {
                Ok(()) => {}
                Err(ExecutionError::Retry(err)) => {
                    debug!(
                        target: "task",
                        "local reservation conflicted on attempt {attempt}: {err}"
                    );
                    sleep(scheduling_retry_backoff(attempt)).await;
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => return Err(err),
            }

            let rollback = || ReservedResources::from_plans(&local_plans);
            let prepared_remote_plans = match self.prepare_remote_leases(&remote_plans).await {
                Ok((map, prepared)) => {
                    reserved_remote = map;
                    prepared
                }
                Err(ExecutionError::Retry(err)) => {
                    debug!(
                        target: "task",
                        "remote lease prepare conflicted on attempt {attempt}: {err}"
                    );
                    self.release_local_resources(&rollback()).await;
                    reserved_remote.clear();
                    sleep(scheduling_retry_backoff(attempt)).await;
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => {
                    self.release_local_resources(&rollback()).await;
                    reserved_remote.clear();
                    return Err(err);
                }
            };

            let remote_specs = match self
                .materialize_remote_specs(view, &prepared_remote_plans)
                .await
            {
                Ok(specs) => specs,
                Err(ExecutionError::Retry(err)) => {
                    debug!(
                        target: "task",
                        "remote materialization conflicted on attempt {attempt}: {err}"
                    );
                    self.abort_remote_leases(&reserved_remote).await;
                    reserved_remote.clear();
                    self.release_local_resources(&rollback()).await;
                    sleep(scheduling_retry_backoff(attempt)).await;
                    continue;
                }
                Err(ExecutionError::Fatal(err)) => {
                    self.abort_remote_leases(&reserved_remote).await;
                    reserved_remote.clear();
                    self.release_local_resources(&rollback()).await;
                    return Err(err);
                }
            };

            match self.start_local_instances(&mut local_plans).await {
                Ok(local_specs) => {
                    reserved_remote.clear();
                    let mut ordered: Vec<Option<WorkloadSpec>> = vec![None; intents.len()];

                    for (idx, spec) in remote_specs.into_iter().chain(local_specs) {
                        ordered[idx] = Some(spec);
                    }

                    let specs: Vec<WorkloadSpec> = ordered
                        .into_iter()
                        .map(|spec| {
                            spec.ok_or_else(|| anyhow!("missing workload spec after execution"))
                        })
                        .collect::<Result<_, _>>()?;

                    return Ok(specs);
                }
                Err(err) => {
                    debug!(
                        target: "task",
                        "local execution failed; rolling back remote tasks: {err}"
                    );
                    self.signal_remote_stop(&remote_specs).await;
                    self.abort_remote_leases(&reserved_remote).await;
                    reserved_remote.clear();
                    return Err(err);
                }
            }
        }

        Err(anyhow::Error::new(WorkloadStartAttemptsExhausted::new(
            WORKLOAD_START_MAX_ATTEMPTS,
        )))
    }

    /// Returns the store change clock used to invalidate service inventory projections.
    pub(crate) fn workload_change_clock(&self) -> u64 {
        self.core.store.change_clock()
    }

    /// Returns workload specifications filtered according to the provided list policy.
    pub async fn list_workloads(
        &self,
        filter: &WorkloadStateFilter,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let workload_values = self.load_workload_value_index().await?;
        let mut specs = Vec::with_capacity(workload_values.len());
        for (id, value) in workload_values.iter() {
            let spec = value_to_spec(*id, value.clone());
            let hidden_pending_group = filter.is_active_only()
                && matches!(spec.admission_state, WorkloadAdmissionState::PendingGroup);
            if filter.accepts(&spec.state) && !hidden_pending_group {
                specs.push(spec);
            }
        }
        specs.sort_unstable_by_key(|spec| spec.id);
        Ok(specs)
    }

    /// Let the service controller choose compatible targets before it pins
    /// individual replicas. Only the worker can turn a proposal into a lease.
    pub(crate) fn available_gpu_inventory(
        &self,
    ) -> anyhow::Result<HashMap<Uuid, crate::gpu::GpuInventory<()>>> {
        let mut inventory = HashMap::new();
        for digest in self.core.scheduler.scheduler_digests()? {
            if !digest.gpu_capacity.is_empty() {
                let gpus = crate::gpu::GpuInventory::remote(digest.available_gpus().cloned());
                inventory.insert(digest.node_id, gpus);
            }
        }

        Ok(inventory)
    }

    /// Selects service-owned tasks before copying specs so unrelated task configuration is not cloned.
    pub(crate) async fn service_workloads(
        &self,
        service_name: &str,
    ) -> Result<Vec<WorkloadSpec>, anyhow::Error> {
        let values = self.load_workload_value_index().await?;
        let specs = values
            .iter()
            .filter(|(_, value)| {
                value
                    .service_owner()
                    .is_some_and(|owner| owner.service_name == service_name)
            })
            .map(|(id, value)| value_to_spec(*id, value.clone()))
            .collect();

        Ok(specs)
    }

    /// Read the local create receipts on the same database as workload assignments.
    pub(crate) fn database(&self) -> &mantissa_store::database::Database {
        &self.runtime.database
    }

    /// Retain only the next page of sandbox keys before copying workload details.
    pub(crate) async fn sandbox_page(
        &self,
        after: Option<Uuid>,
        limit: usize,
    ) -> anyhow::Result<Vec<WorkloadSpec>> {
        let values = self.load_workload_value_index().await?;
        let mut ids = std::collections::BinaryHeap::with_capacity(limit + 1);

        for (&id, value) in values.iter() {
            if after.is_some_and(|cursor| id <= cursor)
                || value.kind() != crate::workload::model::WorkloadKind::Sandbox
            {
                continue;
            }

            ids.push(id);
            if ids.len() > limit {
                ids.pop();
            }
        }

        Ok(ids
            .into_sorted_vec()
            .into_iter()
            .map(|id| value_to_spec(id, values[&id].clone()))
            .collect())
    }

    /// Selects one running replica without copying task configurations or sorting the task set.
    pub(crate) async fn select_service_exec_task(
        &self,
        service_name: &str,
        template: &str,
        replica: Option<u16>,
    ) -> Result<Option<(Uuid, u16)>, anyhow::Error> {
        let values = self.load_workload_value_index().await?;
        let selected = values
            .iter()
            .filter_map(|(id, value)| {
                let owner = value.service_owner()?;
                (owner.service_name == service_name
                    && owner.template == template
                    && value.state == WorkloadPhase::Running
                    && replica.is_none_or(|replica| owner.replica == replica))
                .then_some((id, value, owner))
            })
            .min_by(
                |(left_id, left, left_owner), (right_id, right, right_owner)| {
                    right_owner
                        .service_epoch
                        .cmp(&left_owner.service_epoch)
                        .then(left_owner.replica.cmp(&right_owner.replica))
                        .then(right.created_at.cmp(&left.created_at))
                        .then(left_id.cmp(right_id))
                },
            );

        Ok(selected.map(|(id, _, owner)| (*id, owner.replica)))
    }

    /// Applies a batch of assignment rows delivered directly by the coordinating owner.
    ///
    /// Direct assignment delivery is the hot path for remote placements. The owner still keeps a
    /// local copy for MST repair, but the target node can persist and reconcile the rows without
    /// waiting for global workload gossip.
    pub(crate) async fn apply_target_assignment_batch(
        &self,
        view: ClusterViewId,
        coordinator_node_id: Uuid,
        target_node_id: Uuid,
        specs: Vec<WorkloadSpec>,
    ) -> Result<usize, anyhow::Error> {
        let active_view = self.core.registry.cluster_view().active_view();
        if view != active_view {
            return Err(anyhow!(
                "workload assignment view {view} does not match the target view {active_view}"
            ));
        }

        if self.core.registry.node_is_out_of_view(coordinator_node_id) {
            return Err(anyhow!(
                "workload assignment coordinator {coordinator_node_id} is outside view {view}"
            ));
        }

        if target_node_id != self.local_node_id {
            return Err(anyhow!(
                "assignment batch targets node {target_node_id}, but local node is {}",
                self.local_node_id
            ));
        }

        for spec in &specs {
            if spec.node_id != self.local_node_id {
                return Err(anyhow!(
                    "assignment {} targets node {}, but local node is {}",
                    spec.id,
                    spec.node_id,
                    self.local_node_id
                ));
            }

            if let Some(lease_coordinator) = spec.lease_coordinator_node_id
                && lease_coordinator != coordinator_node_id
            {
                return Err(anyhow!(
                    "assignment {} carries lease coordinator {}, but batch coordinator is {}",
                    spec.id,
                    lease_coordinator,
                    coordinator_node_id
                ));
            }
        }

        let applied = specs.len();
        for spec in specs {
            self.handle_event_in_view(WorkloadEvent::UpsertSpec(Box::new(spec)), Some(view))
                .await?;
        }

        Ok(applied)
    }

    /// Resolves one operator-provided workload identifier as a full UUID or unique visible prefix.
    pub async fn resolve_workload_id(&self, selector: &str) -> Result<Uuid, anyhow::Error> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("task id must not be empty"));
        }

        if let Ok(id) = Uuid::parse_str(trimmed) {
            return Ok(id);
        }

        let (actives, _) = self
            .core
            .store
            .load_all()
            .map_err(|e| anyhow!("workload store load_all failed: {e}"))?;

        match_task_id_prefix(
            trimmed,
            actives.into_iter().filter_map(|(key, snapshot)| {
                crate::workload::model::select_best_workload_value(snapshot.as_slice())
                    .map(|_| key.to_uuid())
            }),
        )
    }

    /// Returns the replicated lifecycle phase for each provided workload identifier so higher level
    /// controllers can determine whether a rollout has converged cluster-wide yet.
    pub async fn workload_phase_snapshot(
        &self,
        ids: &[Uuid],
    ) -> Result<Vec<(Uuid, Option<WorkloadPhase>)>, anyhow::Error> {
        let mut states = Vec::with_capacity(ids.len());
        for id in ids {
            let key = UuidKey::from(*id);
            let snapshot = self
                .core
                .store
                .get_snapshot(&key)
                .map_err(|e| anyhow::anyhow!("workload lookup failed: {e}"))?;

            let state = snapshot
                .and_then(|snap| {
                    crate::workload::model::select_best_workload_value(snap.as_slice())
                })
                .map(|value| value.state);
            states.push((*id, state));
        }
        Ok(states)
    }

    /// Returns the exact persisted status for a workload only when this node owns it.
    ///
    /// Service cutover uses this narrow lookup to distinguish delayed replicated status from the
    /// target node stopping or removing a replacement. A never-seen row remains distinct from a
    /// durable removal because failed direct assignment delivery may still arrive through MST sync.
    pub(crate) async fn owned_workload_status(
        &self,
        id: Uuid,
    ) -> Result<OwnedWorkloadStatus, anyhow::Error> {
        let key = UuidKey::from(id);
        let snapshot = self
            .core
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow!("owned workload status lookup failed: {e}"))?;

        if let Some(snapshot) = snapshot.as_ref() {
            if let Some(value) =
                crate::workload::model::select_best_workload_value(snapshot.as_slice())
            {
                if value.node_id != self.local_node_id {
                    return Ok(OwnedWorkloadStatus::NotOwned(value.node_id));
                }
                let spec = value_to_spec(id, value);
                return Ok(OwnedWorkloadStatus::Status(Box::new(spec_to_status(&spec))));
            }
            if select_removed_task_epoch(snapshot.as_slice()).is_some() {
                return Ok(OwnedWorkloadStatus::Removed);
            }
        }

        if self
            .core
            .store
            .has_tombstone(&key)
            .map_err(|e| anyhow!("owned workload tombstone lookup failed: {e}"))?
        {
            Ok(OwnedWorkloadStatus::Removed)
        } else {
            Ok(OwnedWorkloadStatus::Missing)
        }
    }

    /// Returns compact node progress records for one service generation.
    ///
    /// Progress records are keyed by service generation and node id, so callers can probe one
    /// compact row per known node instead of scanning every workload replica row.
    pub async fn service_generation_progress(
        &self,
        service_id: Uuid,
        service_epoch: u64,
    ) -> Result<Vec<ServiceGenerationProgressRecord>, anyhow::Error> {
        let mut node_ids = self
            .core
            .registry
            .known_peers()
            .map_err(|e| anyhow!("known peer snapshot failed: {e}"))?;
        node_ids.push(self.local_node_id);
        node_ids.sort_unstable();
        node_ids.dedup();

        let mut records = Vec::new();
        for node_id in node_ids {
            let progress_id =
                compute_service_generation_progress_id(service_id, service_epoch, node_id);
            let Some(snapshot) = self
                .core
                .store
                .get_snapshot(&UuidKey::from(progress_id))
                .map_err(|e| anyhow!("service progress lookup failed: {e}"))?
            else {
                continue;
            };
            let Some(record) = select_best_service_generation_progress_record(snapshot.as_slice())
            else {
                continue;
            };
            if record.service_id == service_id && record.service_epoch == service_epoch {
                records.push(record);
            }
        }

        Ok(records)
    }

    /// Fetches the latest replicated workload spec for the provided identifier so higher level
    /// reconcilers can reason about controller-to-workload relationships without mutating state.
    pub async fn inspect_workload(&self, id: Uuid) -> Result<WorkloadSpec, anyhow::Error> {
        self.load_spec(id).await
    }

    /// Check removal history before retrying an admission with a fixed workload ID.
    pub(crate) async fn workload_removed(&self, id: Uuid) -> Result<bool, anyhow::Error> {
        if self.should_ignore_removed_task(id, 0).await? {
            return Ok(true);
        }

        self.core
            .store
            .has_tombstone(&UuidKey::from(id))
            .map_err(|error| anyhow!("task tombstone lookup failed: {error}"))
    }

    /// Distinguishes missing tasks from storage failures before inspection or controller decisions.
    pub(crate) async fn try_inspect_workload(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkloadSpec>, anyhow::Error> {
        self.try_load_spec(id).await
    }

    /// Adds local startup detail to task inspection while leaving replicated lifecycle state authoritative.
    pub(crate) async fn local_startup_reason(&self, spec: &WorkloadSpec) -> Option<String> {
        if spec.node_id != self.local_node_id
            || spec.execution_platform != ExecutionPlatform::MicroVm
            || spec.state != WorkloadPhase::Creating
        {
            return None;
        }

        let runtime = self.named_runtime_ref_for_spec(spec).ok()?;
        let info = self
            .runtime
            .runtime_set
            .inspect_instance(&runtime)
            .await
            .ok()?;
        let reason = match info.state.raw_status.as_deref()? {
            "created" | "preparing" | "prepared" => "preparing the microVM",
            "booting" => "booting the microVM",
            "configuring" => "configuring the guest",
            "configured" | "starting" => "starting the guest application",
            "failed" | "dead" => return info.state.error,
            _ => return None,
        };

        Some(reason.into())
    }

    /// Returns the stable local node identifier used by ownership-sensitive workload workflows.
    pub fn local_node_id(&self) -> Uuid {
        self.local_node_id
    }

    #[allow(dead_code)]
    pub async fn workload_owned_locally(&self, id: Uuid) -> Result<bool, anyhow::Error> {
        let spec = self.load_spec(id).await?;
        Ok(spec.node_id == self.local_node_id)
    }

    /// Returns the capabilities exposed by the runtime backend selected for one workload spec.
    fn workload_runtime_capabilities(&self, spec: &WorkloadSpec) -> Option<RuntimeCapabilities> {
        self.runtime.runtime_set.capabilities_for_requirements(
            spec.execution_platform,
            spec.isolation_mode,
            spec.isolation_profile.as_deref(),
            &state::runtime_requirements(spec).feature_flags,
        )
    }

    /// Builds the deterministic backend-qualified runtime reference for one locally named workload.
    ///
    /// This keeps name-addressable runtime operations available when the in-memory instance cache
    /// is empty and the backend does not surface enough inventory for rediscovery.
    fn named_runtime_ref_for_spec(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<RuntimeInstanceRef, anyhow::Error> {
        self.runtime
            .runtime_set
            .named_runtime_ref(
                &format!("mantissa-{}", spec.id),
                &state::runtime_requirements(spec),
            )
            .map_err(|err| anyhow!("failed to resolve runtime backend for {}: {err}", spec.id))
    }

    /// Resolves one backend-qualified runtime reference for a locally owned workload.
    async fn resolve_local_runtime_for_spec(
        &self,
        spec: &WorkloadSpec,
        action: &str,
    ) -> Result<RuntimeInstanceRef, anyhow::Error> {
        match self.resolve_live_instance_ref_for_task(spec).await {
            Ok(Some(runtime)) => {
                self.local_state
                    .local_instances
                    .lock()
                    .await
                    .insert(spec.id, runtime.clone());
                Ok(runtime)
            }
            Ok(None) => Err(anyhow!(
                "workload {} runtime is not present for {action}",
                spec.id
            )),
            Err(err) => Err(anyhow!(
                "workload {action} preflight failed for {}: {err}",
                spec.id
            )),
        }
    }

    /// Streams log frames for one locally owned workload into the provided bounded channel.
    ///
    /// The RPC layer uses this to connect a local runtime log stream to a Cap'n Proto sink
    /// without exposing transport-specific concerns to the runtime abstraction. The assigned
    /// backend can still serve retained logs when it cannot admit new workloads.
    pub async fn stream_local_workload_logs(
        &self,
        id: Uuid,
        options: &RuntimeLogsOptions,
        logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec.node_id != self.local_node_id {
            return Err(anyhow!(
                "workload {id} is owned by remote node {}",
                spec.node_id
            ));
        }
        let runtime = match self.resolve_live_instance_ref_for_task(&spec).await {
            Ok(Some(runtime)) => {
                self.local_state
                    .local_instances
                    .lock()
                    .await
                    .insert(spec.id, runtime.clone());
                runtime
            }
            Ok(None) => self.named_runtime_ref_for_spec(&spec)?,
            Err(err) => {
                return Err(anyhow!(
                    "workload log streaming preflight failed for {}: {err}",
                    spec.id
                ));
            }
        };

        if !self
            .runtime
            .runtime_set
            .capabilities_for_runtime(&runtime)
            .is_some_and(|capabilities| capabilities.logs)
        {
            return Err(anyhow!("runtime backend does not support log streaming"));
        }

        self.runtime
            .runtime_set
            .stream_instance_logs(&runtime, options, logs_tx)
            .await
            .map_err(|err| anyhow!("workload log stream failed for {id}: {err}"))
    }

    /// Attaches to one locally owned workload and bridges runtime stdio through bounded channels.
    ///
    /// The RPC layer uses this to keep the attach data path transport-agnostic while still
    /// preserving backpressure for both output frames and stdin chunks.
    pub async fn attach_local_workload(
        &self,
        id: Uuid,
        options: &RuntimeAttachOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec.node_id != self.local_node_id {
            return Err(anyhow!(
                "workload {id} is owned by remote node {}",
                spec.node_id
            ));
        }
        if !self
            .workload_runtime_capabilities(&spec)
            .map(|capabilities| capabilities.attach)
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "runtime backend does not support interactive attach"
            ));
        }
        let runtime = self.resolve_local_runtime_for_spec(&spec, "attach").await?;
        let mut runtime_options = options.clone();
        let runtime_info = self
            .runtime
            .runtime_set
            .inspect_instance(&runtime)
            .await
            .map_err(|err| anyhow!("workload attach inspect failed for {id}: {err}"))?;
        let runtime_tty = runtime_info.config.tty.unwrap_or(spec.tty);
        if runtime_tty != spec.tty {
            debug!(
                task = %id,
                spec_tty = spec.tty,
                runtime_tty,
                "workload attach detected persisted tty mismatch, using runtime instance setting"
            );
        }
        runtime_options.tty = runtime_tty;

        self.runtime
            .runtime_set
            .attach_instance(&runtime, &runtime_options, output_tx, input_rx)
            .await
            .map_err(|err| anyhow!("workload attach failed for {id}: {err}"))
    }

    /// Starts one streamed exec session inside a locally owned workload instance.
    ///
    /// The RPC layer uses this to keep remote exec transport-agnostic while the runtime owns
    /// command creation, tty allocation, and exit-code reporting.
    pub async fn exec_local_workload(
        &self,
        id: Uuid,
        options: &RuntimeExecOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> Result<RuntimeExecResult, anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec.node_id != self.local_node_id {
            return Err(anyhow!(
                "workload {id} is owned by remote node {}",
                spec.node_id
            ));
        }
        if !matches!(spec.state, WorkloadPhase::Running) {
            return Err(anyhow!(
                "workload {id} is not running (state: {:?})",
                spec.state
            ));
        }
        if !self
            .workload_runtime_capabilities(&spec)
            .map(|capabilities| capabilities.interactive_exec)
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "runtime backend does not support interactive exec sessions"
            ));
        }
        let runtime = self.resolve_local_runtime_for_spec(&spec, "exec").await?;
        if spec.sandbox_expiry().is_some() {
            // Resolve the handle before the final admission check. A stop may
            // have arrived while the backend was inspecting this instance.
            let current = self.load_spec(id).await?;
            anyhow::ensure!(
                current.state == WorkloadPhase::Running
                    && !current.sandbox_expired()
                    && current.owner == spec.owner
                    && current.node_id == spec.node_id
                    && current.task_epoch == spec.task_epoch
                    && current.launch_attempt == spec.launch_attempt,
                "sandbox {id} is no longer ready"
            );
        }

        self.runtime
            .runtime_set
            .exec_instance_stream(&runtime, options, output_tx, input_rx)
            .await
            .map_err(|err| anyhow!("workload exec failed for {id}: {err}"))
    }

    /// Verifies that a locally owned workload still has a running runtime before an interactive
    /// attach or exec session is accepted.
    ///
    /// This lets the RPC path reject stale "running" task records when the runtime instance has already
    /// exited, instead of returning an empty attach/exec stream that looks like success to the
    /// CLI.
    async fn ensure_local_workload_runtime_running(
        &self,
        id: Uuid,
        action: &str,
    ) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec.node_id != self.local_node_id {
            return Err(anyhow!(
                "workload {id} is owned by remote node {}",
                spec.node_id
            ));
        }
        if !matches!(spec.state, WorkloadPhase::Running) {
            return Err(anyhow!(
                "workload {id} is not running (state: {:?})",
                spec.state
            ));
        }

        let runtime = self.resolve_local_runtime_for_spec(&spec, action).await?;
        let info = self
            .runtime
            .runtime_set
            .inspect_instance(&runtime)
            .await
            .map_err(|err| anyhow!("workload {action} preflight failed for {id}: {err}"))?;

        if spec.sandbox_expiry().is_some() {
            anyhow::ensure!(
                launch::matches_sandbox_launch(&spec, &info),
                "sandbox runtime identity changed"
            );
        }

        let running = info.state.running.unwrap_or(false);
        if !running {
            return Err(anyhow!("workload {id} runtime is not running"));
        }

        Ok(())
    }

    /// Verifies that a locally owned workload still has a running runtime before attach is accepted.
    pub async fn ensure_local_workload_attachable(&self, id: Uuid) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if !self
            .workload_runtime_capabilities(&spec)
            .map(|capabilities| capabilities.attach)
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "runtime backend does not support interactive attach"
            ));
        }
        self.ensure_local_workload_runtime_running(id, "attach")
            .await
    }

    /// Verifies that a locally owned workload still has a running runtime before exec is accepted.
    pub async fn ensure_local_workload_executable(&self, id: Uuid) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if !self
            .workload_runtime_capabilities(&spec)
            .map(|capabilities| capabilities.interactive_exec)
            .unwrap_or(false)
        {
            return Err(anyhow!(
                "runtime backend does not support interactive exec sessions"
            ));
        }
        self.ensure_local_workload_runtime_running(id, "exec").await
    }

    /// Requests a workload transition into `Stopping` and broadcasts the desired state.
    ///
    /// Local workloads are transitioned declaratively and drained by reconciliation. Remote workloads are
    /// delegated to the owning node so the owner records the stop intent and gossips it.
    pub async fn request_workload_stop(&self, id: Uuid) -> Result<WorkloadSpec, anyhow::Error> {
        let spec = self.load_spec(id).await?;
        self.stop_assignment(spec).await
    }

    /// Recheck the assignment at the worker so delayed stops cannot affect a later launch.
    pub(crate) async fn stop_owned_launch(
        &self,
        id: Uuid,
        owner: Option<&WorkloadOwner>,
        epoch: u64,
        attempt: u64,
    ) -> anyhow::Result<WorkloadSpec> {
        let spec = self.load_spec(id).await?;
        anyhow::ensure!(
            spec.node_id == self.local_node_id,
            "workload moved to another worker"
        );
        anyhow::ensure!(
            spec.owner.as_ref() == owner
                && spec.task_epoch == epoch
                && spec.launch_attempt == attempt,
            "workload launch changed before stop"
        );

        let already_stopping =
            matches!(spec.state, WorkloadPhase::Stopping | WorkloadPhase::Stopped);
        let updated = self.stop_assignment(spec).await?;
        if updated.sandbox_expiry().is_some() && !already_stopping {
            // Close admission before returning, then let cleanup proceed without
            // holding the RPC open while the runtime stops its processes.
            let manager = self.clone();
            tokio::task::spawn_local(async move {
                if let Err(error) = manager.reconcile_requested_stop(id).await {
                    tracing::warn!(target: "task", %id, "sandbox stop pending: {error:#}");
                }
            });
        }

        Ok(updated)
    }

    /// Route a sandbox stop with the observed identity intact across the RPC.
    pub(crate) async fn request_exact_stop(&self, spec: &WorkloadSpec) -> anyhow::Result<()> {
        if spec.node_id == self.local_node_id {
            self.stop_owned_launch(
                spec.id,
                spec.owner.as_ref(),
                spec.task_epoch,
                spec.launch_attempt,
            )
            .await?;
        } else {
            self.stop_remote_workload(spec).await?;
        }
        Ok(())
    }

    /// Let the worker persist the transition before reporting a successful stop request.
    async fn stop_assignment(&self, spec: WorkloadSpec) -> anyhow::Result<WorkloadSpec> {
        if matches!(spec.state, WorkloadPhase::Stopping | WorkloadPhase::Stopped) {
            return Ok(spec);
        }

        if spec.node_id != self.local_node_id {
            return self.stop_remote_workload(&spec).await;
        }

        let mut updated = spec;
        updated.phase_version = updated.phase_version.saturating_add(1);
        updated.state = WorkloadPhase::Stopping;
        updated.phase_reason = None;
        updated.phase_progress = None;
        updated.updated_at = Utc::now().to_rfc3339();
        self.persist_spec(&updated).await?;
        self.enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(updated.clone())))
            .await?;
        Ok(updated)
    }

    /// Finishes stopping a superseded task whose node can no longer update its task record.
    /// Saves the stop in the view that authorized cleanup so a concurrent split can reject it.
    pub(crate) async fn retire_unavailable_service_workload(
        &self,
        id: Uuid,
        view: ClusterViewId,
        reason: impl Into<String>,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec
            .owner
            .as_ref()
            .and_then(|owner| owner.as_service_replica())
            .is_none()
        {
            return Err(anyhow!(
                "workload {id} is not service-owned and cannot be retired by service cleanup"
            ));
        }

        if matches!(
            spec.state,
            WorkloadPhase::Stopped | WorkloadPhase::Failed | WorkloadPhase::Exited(_)
        ) {
            self.cleanup_retired_service_workload_attachments(id)
                .await?;
            return Ok(spec);
        }

        let mut updated = spec;
        updated.phase_version = updated.phase_version.saturating_add(1);
        updated.state = WorkloadPhase::Stopped;
        updated.phase_reason = Some(reason.into());
        updated.phase_progress = None;
        updated.updated_at = Utc::now().to_rfc3339();

        self.persist_value_in_view(id, &spec_to_value(&updated), Some(view))
            .await?;
        self.buffer_gossip_event(
            WorkloadEvent::UpsertSpec(Box::new(updated.clone())),
            Some(view),
        )
        .await;
        self.cleanup_retired_service_workload_attachments(id)
            .await?;

        Ok(updated)
    }

    /// Removes attachments for an unavailable service task after a stop has been requested.
    /// Reconciliation can retry this when delayed replication brings back an attachment.
    pub(crate) async fn cleanup_retired_service_workload_attachments(
        &self,
        id: Uuid,
    ) -> Result<(), anyhow::Error> {
        self.teardown_runtime_attachments(id, HashSet::new(), true)
            .await
            .with_context(|| format!("retire network attachments for unavailable workload {id}"))
    }

    /// Re-drives final local stop cleanup for one workload row that is already in a terminal stop state.
    ///
    /// Inactive-service reconciliation uses this to keep draining lingering local `Stopping`
    /// rows after the service registry entry has already transitioned into teardown. Callers that
    /// need this to run in the background should spawn it. Direct callers await completion so tests
    /// and narrow callers can drive the cleanup directly.
    pub(crate) async fn reconcile_requested_stop(&self, id: Uuid) -> Result<(), anyhow::Error> {
        let spec = self.load_spec(id).await?;
        if spec.node_id != self.local_node_id {
            return Ok(());
        }
        if !matches!(spec.state, WorkloadPhase::Stopping | WorkloadPhase::Stopped) {
            return Ok(());
        }

        let Some(reconcile_guard) = self.try_begin_reconcile(id).await else {
            return Ok(());
        };
        let _reconcile_guard = reconcile_guard;
        self.ensure_task_stopped(spec).await
    }

    /// Updates whether a task's network attachments may receive service traffic.
    ///
    /// Attachment publication is separate from attachment readiness so controllers can stage
    /// start-first handoffs: publish a replacement only after it is ready, and withdraw the old
    /// endpoint before asking the runtime to stop.
    pub async fn set_task_traffic_published(
        &self,
        task_id: Uuid,
        traffic_published: bool,
    ) -> Result<WorkloadTrafficPublicationUpdate, anyhow::Error> {
        let attachments = self
            .networking
            .network_registry
            .list_attachments_for_task(task_id)
            .context("list attachments for traffic publication update")?;
        if attachments.is_empty() {
            return Ok(WorkloadTrafficPublicationUpdate::NoAttachments);
        }
        let mut changed = false;
        let mut changed_networks = HashSet::new();

        for mut attachment in attachments {
            if attachment.traffic_published == traffic_published {
                continue;
            }
            attachment.set_traffic_published(traffic_published);
            changed_networks.insert(attachment.network_id);
            self.networking
                .network_registry
                .upsert_attachment(attachment)
                .await
                .context("persist attachment traffic publication update")?;
            changed = true;
        }

        if changed {
            if let Some(sender) = &self.networking.forwarding_events {
                for network_id in changed_networks {
                    // Discovery refresh is best-effort, so ignore send failures if the network
                    // controller has already shut down.
                    let _ = sender.send(ForwardingEvent::TrafficPublicationChanged { network_id });
                }
            }
            Ok(WorkloadTrafficPublicationUpdate::Updated)
        } else {
            Ok(WorkloadTrafficPublicationUpdate::Unchanged)
        }
    }

    /// Withdraw service traffic from every local attachment row before restart recovery begins.
    ///
    /// Attachment publication is durable replicated state. After a daemon restart, local service
    /// tasks can still have persisted `traffic_published=true` rows even though the node has not
    /// rebuilt its bridge, BPF, and runtime attachment path yet. Clearing that bit up front keeps
    /// remote discovery from selecting those stale local backends until the local node explicitly
    /// republishes them as ready.
    pub async fn withdraw_local_service_traffic_publication(&self) -> Result<usize, anyhow::Error> {
        let attachments = self
            .networking
            .network_registry
            .list_attachments(None)
            .context("list attachments for startup traffic withdrawal")?;

        let mut updated = 0usize;
        for mut attachment in attachments {
            if attachment.node_id != self.local_node_id
                || !attachment.traffic_published
                || attachment.service_name.is_none()
            {
                continue;
            }

            attachment.set_traffic_published(false);
            self.networking
                .network_registry
                .upsert_attachment(attachment)
                .await
                .context("persist startup service traffic withdrawal")?;
            updated = updated.saturating_add(1);
        }

        Ok(updated)
    }

    /// Waits until every declared task network is ready for service traffic and then publishes it.
    ///
    /// Service controllers use this during steady-state healing and start-first handoff so
    /// replacement endpoints only become visible after the runtime has created attachment rows,
    /// marked them ready, and the local network peer has rebuilt forwarding state.
    pub async fn publish_task_traffic_when_ready(
        &self,
        task_id: Uuid,
        timeout: Duration,
    ) -> Result<(), anyhow::Error> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.ensure_task_service_traffic_ready(task_id).await? {
                return Ok(());
            }

            if tokio::time::Instant::now() >= deadline {
                return Err(anyhow!(
                    "timed out waiting for task {} network attachments to become traffic-ready",
                    task_id
                ));
            }

            sleep(Duration::from_millis(200)).await;
        }
    }

    /// Returns true once every declared network attachment is ready and published for service
    /// traffic, publishing attachment rows as soon as they exist.
    ///
    /// Staged service deployment uses this to avoid launching downstream templates until the
    /// upstream template can actually participate in service discovery and dataplane forwarding.
    pub async fn ensure_task_service_traffic_ready(
        &self,
        task_id: Uuid,
    ) -> Result<bool, anyhow::Error> {
        let spec = self.load_spec(task_id).await?;
        self.ensure_service_traffic_ready_for(&spec).await
    }

    /// Checks the attachments declared by the observed workload. Dependency checks can use
    /// the same workload row for its phase and its network requirements.
    pub(crate) async fn ensure_service_traffic_ready_for(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<bool, anyhow::Error> {
        if spec.networks.is_empty() {
            return Ok(true);
        }

        let task_id = spec.id;
        let expected = spec.networks.len();
        let attachments = self
            .networking
            .network_registry
            .list_attachments_for_task(task_id)
            .context("list attachments while checking task traffic readiness")?;
        if attachments.len() < expected {
            return Ok(false);
        }

        let ready = attachments.iter().all(|attachment| attachment.is_ready());
        let mut networks_ready = true;
        for attachment in &attachments {
            let peer_ready = self
                .networking
                .network_registry
                .get_peer_state(attachment.network_id, attachment.node_id)
                .context(
                    "load attachment node network peer state while checking task traffic readiness",
                )?
                .is_some_and(|state| state.is_ready());
            if !peer_ready {
                networks_ready = false;
                break;
            }
        }
        let published = attachments
            .iter()
            .all(|attachment| attachment.traffic_published);
        let publishable = ready && networks_ready;

        if published && !publishable {
            self.set_task_traffic_published(task_id, false).await?;
            return Ok(false);
        }

        if !published {
            if publishable {
                self.set_task_traffic_published(task_id, true).await?;
            }
            return Ok(false);
        }

        Ok(publishable)
    }

    /// Ensures every networked task in one service generation is ready for service traffic.
    ///
    /// Deployment readiness uses this batch path after workload phases have reached `Running`.
    /// It checks attachment and peer readiness from cached network projections, publishes rows that
    /// have become routable, withdraws stale published rows, and returns true only after a later pass
    /// observes all expected networked replicas as already published.
    pub async fn ensure_service_generation_traffic_ready(
        &self,
        service: &ServiceSpecValue,
    ) -> Result<bool, anyhow::Error> {
        let (expected_by_task, expected_networked_slots) =
            Self::service_network_attachment_expectations(service);
        if expected_networked_slots == 0 {
            return Ok(true);
        }
        if expected_by_task.len() != expected_networked_slots {
            return Ok(false);
        }

        let task_ids = expected_by_task.keys().copied().collect::<HashSet<_>>();
        let attachments_by_task = self
            .networking
            .network_registry
            .list_attachments_for_tasks(&task_ids)
            .context("list service generation attachments while checking traffic readiness")?;

        let mut peer_ready_cache: HashMap<(Uuid, Uuid), bool> = HashMap::new();
        let mut publish_tasks = Vec::new();
        let mut withdraw_tasks = Vec::new();
        let mut all_ready = true;

        for (task_id, expected_networks) in expected_by_task {
            let attachments = attachments_by_task
                .get(&task_id)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let mut matched_attachments = 0usize;
            let mut attachments_ready = true;
            let mut peers_ready = true;
            let mut published = true;
            for attachment in attachments {
                if !expected_networks.contains(&attachment.network_id) {
                    continue;
                }

                matched_attachments = matched_attachments.saturating_add(1);
                if !attachment.is_ready() {
                    attachments_ready = false;
                }
                published &= attachment.traffic_published;

                let key = (attachment.network_id, attachment.node_id);
                let peer_ready = match peer_ready_cache.get(&key) {
                    Some(ready) => *ready,
                    None => {
                        let ready = self
                            .networking
                            .network_registry
                            .get_peer_state(attachment.network_id, attachment.node_id)
                            .with_context(|| {
                                format!(
                                    "load network peer state for task {task_id} attachment {}",
                                    attachment.network_id
                                )
                            })?
                            .is_some_and(|state| state.is_ready());
                        peer_ready_cache.insert(key, ready);
                        ready
                    }
                };
                if !peer_ready {
                    peers_ready = false;
                }
            }
            if matched_attachments < expected_networks.len() {
                all_ready = false;
                continue;
            }

            let publishable = attachments_ready && peers_ready;
            match (published, publishable) {
                (true, true) => {}
                (true, false) => {
                    all_ready = false;
                    withdraw_tasks.push(task_id);
                }
                (false, true) => {
                    all_ready = false;
                    publish_tasks.push(task_id);
                }
                (false, false) => {
                    all_ready = false;
                }
            }
        }

        for task_id in withdraw_tasks {
            self.set_task_traffic_published(task_id, false).await?;
        }
        for task_id in publish_tasks {
            self.set_task_traffic_published(task_id, true).await?;
        }

        Ok(all_ready)
    }

    /// Builds the expected network set for each assigned networked task in a service.
    fn service_network_attachment_expectations(
        service: &ServiceSpecValue,
    ) -> (HashMap<Uuid, HashSet<Uuid>>, usize) {
        let mut expected_by_task = HashMap::new();
        let mut expected_networked_slots = 0usize;
        let mut slot_index = 0usize;

        for template in &service.task_templates {
            let networks = template
                .execution
                .networks
                .iter()
                .map(|network| network.network_id)
                .collect::<HashSet<_>>();
            for _ in 0..template.replicas {
                if !networks.is_empty() {
                    expected_networked_slots = expected_networked_slots.saturating_add(1);
                    if let Some(task_id) = service.assigned_replica_id(slot_index) {
                        expected_by_task.insert(task_id, networks.clone());
                    }
                }
                slot_index = slot_index.saturating_add(1);
            }
        }

        (expected_by_task, expected_networked_slots)
    }

    /// Checks that target nodes can decrypt workload secrets before reserving their resources.
    async fn ensure_remote_secret_availability(
        &self,
        plans: &[RemoteStartPlan],
    ) -> Result<(), anyhow::Error> {
        if plans.is_empty() {
            return Ok(());
        }

        let mut required: HashMap<Uuid, HashMap<String, Option<Uuid>>> = HashMap::new();
        for plan in plans {
            let peer_secrets = required.entry(plan.peer_id).or_default();

            let references = plan
                .registry_auth
                .iter()
                .chain(plan.env.iter().filter_map(|entry| entry.secret.as_ref()))
                .chain(plan.secret_files.iter().map(|file| &file.secret));

            for reference in references {
                let value = self.load_secret_reference(reference)?;
                let version = value.current_version.version_id;
                if let Some(existing) = peer_secrets.insert(value.name, Some(version)) {
                    anyhow::ensure!(existing == Some(version), "secret changed during placement");
                }
            }
        }

        for (peer_id, secrets) in &required {
            if secrets.is_empty() {
                continue;
            }

            let session = self
                .core
                .registry
                .session_for_peer(*peer_id)
                .await
                .ok_or_else(|| anyhow!("no active session for peer {peer_id}"))?;
            let request = session.get_secrets_request();
            let secrets_client = request.send().pipeline.get_secrets();

            let mut request = secrets_client.check_available_request();
            {
                let mut references = request.get().init_references(secrets.len() as u32);
                for (index, (name, version)) in secrets.iter().enumerate() {
                    let mut reference = references.reborrow().get(index as u32);
                    reference.set_name(name);
                    if let Some(version) = version {
                        reference.set_version_id(version.as_bytes());
                    }
                }
            }

            let response = timeout(REMOTE_SECRET_CHECK_TIMEOUT, request.send().promise)
                .await
                .with_context(|| format!("secret readiness check timed out on peer {peer_id}"))?
                .context(format!(
                    "failed to query secrets on peer {peer_id} while verifying availability"
                ))?;
            let available = response
                .get()
                .context(format!(
                    "invalid secrets response from peer {peer_id} while verifying availability"
                ))?
                .get_available();

            if !available {
                return Err(anyhow!(
                    "peer {peer_id} secrets are not ready for workload admission"
                ));
            }
        }

        Ok(())
    }

    /// Collects replicated network specs that are eligible for task scheduling decisions.
    fn collect_schedulable_networks(&self) -> Result<HashSet<Uuid>, anyhow::Error> {
        let specs = self
            .networking
            .network_registry
            .list_specs()
            .map_err(|e| anyhow!("failed to load network specs: {e}"))?;

        Ok(specs
            .into_iter()
            .filter(|spec| !spec.is_deleted() && spec.status != NetworkStatus::Deleting)
            .map(|spec| spec.id)
            .collect())
    }

    /// Collects peer network readiness as a placement preference signal, not a hard gate.
    fn collect_network_readiness(&self) -> Result<HashMap<Uuid, HashSet<Uuid>>, anyhow::Error> {
        let mut readiness: HashMap<Uuid, HashSet<Uuid>> = HashMap::new();
        let states = self
            .networking
            .network_registry
            .list_peer_states(None)
            .map_err(|e| anyhow!("failed to load network peer states: {e}"))?;

        for state in states {
            if state.is_ready() {
                readiness
                    .entry(state.peer_id)
                    .or_default()
                    .insert(state.network_id);
            }
        }

        Ok(readiness)
    }
}

#[cfg(test)]
impl Drop for WorkloadManager {
    /// Cleans test-created secret staging roots when the last WorkloadManager clone is released.
    fn drop(&mut self) {
        if Arc::strong_count(&self.local_state.local_instances) != 1 {
            return;
        }
        cleanup_secret_runtime_root(&self.secrets.secret_runtime_root);
        match fs::remove_dir_all(&self.volumes.local_volume_root) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => {
                warn!(
                    target: "task",
                    "failed to remove local volume root {}: {err}",
                    self.volumes.local_volume_root.display()
                );
            }
        }
    }
}

/// Builds the resource summary shown in gang-admission failure details.
fn format_gang_request_summary(intents: &[planner::StartIntent]) -> String {
    let workload_count = intents.len();
    let total_cpu_millis = intents.iter().fold(0u64, |total, intent| {
        total.saturating_add(intent.cpu_millis)
    });
    let total_memory_bytes = intents.iter().fold(0u64, |total, intent| {
        total.saturating_add(intent.memory_bytes)
    });
    let total_gpu_count = intents.iter().fold(0u64, |total, intent| {
        total.saturating_add(intent.gpu.count as u64)
    });

    format!(
        "{} {}, requesting {} CPU millis, {}, and {} {}",
        workload_count,
        pluralize_count(workload_count, "workload", "workloads"),
        total_cpu_millis,
        format_memory_bytes(total_memory_bytes),
        total_gpu_count,
        pluralize_count(total_gpu_count as usize, "GPU", "GPUs")
    )
}

/// Formats memory quantities in a compact binary unit when the value divides cleanly.
fn format_memory_bytes(bytes: u64) -> String {
    const GIB: u64 = 1_024 * 1_024 * 1_024;
    const MIB: u64 = 1_024 * 1_024;

    if bytes >= GIB && bytes.is_multiple_of(GIB) {
        format!("{} GiB memory", bytes / GIB)
    } else if bytes >= MIB && bytes.is_multiple_of(MIB) {
        format!("{} MiB memory", bytes / MIB)
    } else {
        format!("{bytes} bytes memory")
    }
}

/// Returns the singular or plural word that matches one rendered count.
fn pluralize_count(count: usize, singular: &'static str, plural: &'static str) -> &'static str {
    if count == 1 { singular } else { plural }
}

/// Adds an operator-facing gang reservation context around scheduler planning failures.
fn gang_planning_error(err: anyhow::Error, request_summary: &str) -> anyhow::Error {
    let context = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .map(|cause| gang_planning_error_context(cause, request_summary))
        .unwrap_or_else(|| format!("failed to plan gang reservation ({request_summary})"));

    err.context(context)
}

/// Maps one scheduler planning failure into the clearest gang-reservation status detail.
fn gang_planning_error_context(cause: &SchedulingError, request_summary: &str) -> String {
    match cause {
        SchedulingError::SnapshotMissing => {
            format!(
                "scheduler snapshot unavailable while planning gang reservation ({request_summary})"
            )
        }
        SchedulingError::NoCapacityAcrossCluster => {
            format!(
                "not enough schedulable capacity across the cluster for gang reservation ({request_summary})"
            )
        }
        SchedulingError::InsufficientCapacityForBatch => {
            format!(
                "not enough schedulable slots or resources for gang reservation ({request_summary})"
            )
        }
        SchedulingError::InsufficientCapacityOnTarget { target_node } => {
            format!(
                "not enough schedulable slots or resources on target node {target_node} for gang reservation ({request_summary})"
            )
        }
        SchedulingError::TargetNodeUnavailable { task, target_node } => {
            format!(
                "target node {target_node} is unavailable while planning gang reservation for task '{task}' ({request_summary})"
            )
        }
        SchedulingError::TargetSchedulerViewMissing { task, target_node } => {
            format!(
                "scheduler view for target node {target_node} is missing while planning gang reservation for task '{task}' ({request_summary})"
            )
        }
        SchedulingError::NetworksBlocked { networks } => {
            format!(
                "required network specs are missing or deleting while planning gang reservation ({request_summary}); missing {}",
                format_scheduling_networks(networks)
            )
        }
        SchedulingError::LocalNetworksBlocked { task } => {
            format!(
                "local network specs are unavailable while planning gang reservation for task '{task}' ({request_summary})"
            )
        }
        SchedulingError::VolumeStorageBlocked { task } => {
            format!(
                "replicated volume storage is unavailable while planning gang reservation for task '{task}' ({request_summary})"
            )
        }
        SchedulingError::PlacementConstraintsBlocked { task, constraints } => {
            format!(
                "placement constraints are blocking gang reservation for task '{task}' ({request_summary}); {constraints}"
            )
        }
        SchedulingError::RuntimeRequirementsBlocked { task, .. } => {
            format!(
                "runtime requirements are blocking gang reservation for task '{task}' ({request_summary})"
            )
        }
        SchedulingError::HostPortsBlocked { task } => {
            format!(
                "host ports are unavailable while planning gang reservation for task '{task}' ({request_summary})"
            )
        }
    }
}

/// Adds a gang-specific context around one retryable prepare/materialization failure.
fn gang_retry_error(
    stage: &'static str,
    err: anyhow::Error,
    request_summary: &str,
) -> anyhow::Error {
    let context = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulerError>())
        .map(|cause| gang_retry_error_context(stage, cause, request_summary))
        .unwrap_or_else(|| {
            format!("gang reservation {stage} failed retryably ({request_summary})")
        });

    err.context(context)
}

/// Maps one scheduler prepare conflict into an operator-facing gang retry detail.
fn gang_retry_error_context(
    stage: &'static str,
    cause: &SchedulerError,
    request_summary: &str,
) -> String {
    match cause {
        SchedulerError::SnapshotMismatch { .. } => {
            format!(
                "scheduler snapshot changed during {stage} for gang reservation ({request_summary})"
            )
        }
        SchedulerError::SlotsUnavailable { conflicts, .. } => {
            format!(
                "not enough free slots during {stage} for gang reservation ({request_summary}); {} selected {} no longer available",
                conflicts.len(),
                pluralize_count(conflicts.len(), "slot was", "slots were")
            )
        }
        SchedulerError::GpuDevicesUnavailable { conflicts, .. } => {
            format!(
                "not enough free GPU devices during {stage} for gang reservation ({request_summary}); {} selected {} no longer available",
                conflicts.len(),
                pluralize_count(conflicts.len(), "device was", "devices were")
            )
        }
        SchedulerError::UnknownSlots { unknown, .. } => {
            format!(
                "scheduler slots changed during {stage} for gang reservation ({request_summary}); {} selected {} no longer known",
                unknown.len(),
                pluralize_count(unknown.len(), "slot is", "slots are")
            )
        }
        SchedulerError::UnknownGpuDevices { unknown, .. } => {
            format!(
                "scheduler GPU inventory changed during {stage} for gang reservation ({request_summary}); {} selected {} no longer known",
                unknown.len(),
                pluralize_count(unknown.len(), "device is", "devices are")
            )
        }
        SchedulerError::InsufficientResources { task_ids, .. } => {
            format!(
                "not enough scheduler slots or resources during {stage} for gang reservation ({request_summary}); {} {} rejected by the target scheduler",
                task_ids.len(),
                pluralize_count(task_ids.len(), "task was", "tasks were")
            )
        }
        SchedulerError::Uninitialized => {
            format!(
                "target scheduler is not initialized during {stage} for gang reservation ({request_summary})"
            )
        }
        _ => format!("gang reservation {stage} failed retryably ({request_summary})"),
    }
}

/// Builds the final retry-exhausted gang admission error while preserving the last cause.
fn final_gang_retry_error(
    max_attempts: usize,
    request_summary: &str,
    last_retry_error: Option<anyhow::Error>,
) -> anyhow::Error {
    match last_retry_error {
        Some(err) => {
            let last_cause = err.to_string();
            err.context(format!(
                "failed to complete gang slot reservation after {max_attempts} attempts ({request_summary}); last retryable cause: {last_cause}"
            ))
        }
        None => anyhow!(
            "failed to complete gang slot reservation after {max_attempts} attempts ({request_summary})"
        ),
    }
}

/// Identify scheduling errors that should be retried because prerequisites are still converging.
fn is_retryable_scheduling_error(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::SnapshotMissing
                    | SchedulingError::TargetSchedulerViewMissing { .. }
                    | SchedulingError::NetworksBlocked { .. }
                    | SchedulingError::LocalNetworksBlocked { .. }
                    | SchedulingError::VolumeStorageBlocked { .. }
            )
        })
}

/// Returns true when the workload start loop exhausted retry attempts before reaching a verdict.
fn workload_start_error_exhausted_attempts(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<WorkloadStartAttemptsExhausted>()
            .is_some()
    })
}

/// Returns true when one workload-start failure should stay queued at the controller layer.
///
/// Higher-level controllers should keep work pending not only for short-lived convergence
/// failures, but also for pure capacity shortages that may resolve once older workloads drain.
pub(crate) fn workload_start_error_is_retryable(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<crate::images::ImageError>()
            .is_some_and(|error| {
                matches!(
                    error,
                    crate::images::ImageError::Transport(_)
                        | crate::images::ImageError::Capacity(_)
                )
            })
    }) {
        return true;
    }

    if state::is_volume_access_error(err) {
        return true;
    }
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<ServiceShardAssignmentFailure>()
            .is_some_and(|failure| failure.class() == ServiceShardAssignmentFailureClass::Retryable)
    }) {
        return true;
    }

    if workload_start_error_exhausted_attempts(err) {
        return true;
    }

    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::SnapshotMissing
                    | SchedulingError::TargetSchedulerViewMissing { .. }
                    | SchedulingError::NoCapacityAcrossCluster
                    | SchedulingError::InsufficientCapacityForBatch
                    | SchedulingError::InsufficientCapacityOnTarget { .. }
                    | SchedulingError::TargetNodeUnavailable { .. }
                    | SchedulingError::NetworksBlocked { .. }
                    | SchedulingError::LocalNetworksBlocked { .. }
                    | SchedulingError::VolumeStorageBlocked { .. }
            )
        })
}

/// Returns true when a service deployment should stay in `Deploying` and wait for convergence.
///
/// Services already have explicit rollout failure semantics, so pure capacity shortages should
/// consume that controller budget instead of leaving the service indefinitely pending.
pub(crate) fn workload_start_error_requires_service_requeue(err: &anyhow::Error) -> bool {
    if state::is_volume_access_error(err) {
        return true;
    }
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<ServiceShardAssignmentFailure>()
            .is_some_and(|failure| failure.class() == ServiceShardAssignmentFailureClass::Retryable)
    }) {
        return true;
    }

    if workload_start_error_exhausted_attempts(err) {
        return true;
    }

    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::SnapshotMissing
                    | SchedulingError::TargetSchedulerViewMissing { .. }
                    | SchedulingError::NetworksBlocked { .. }
                    | SchedulingError::LocalNetworksBlocked { .. }
                    | SchedulingError::VolumeStorageBlocked { .. }
            )
        })
}

/// Returns true when one workload-start failure contains a host-port placement rejection.
pub(crate) fn workload_start_error_contains_host_ports_blocked(err: &anyhow::Error) -> bool {
    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| matches!(cause, SchedulingError::HostPortsBlocked { .. }))
}

/// Builds a concise service-facing detail for retryable workload start failures.
pub(crate) fn workload_start_retryable_detail(err: &anyhow::Error) -> Option<String> {
    if state::is_volume_access_error(err) {
        return Some(err.to_string());
    }
    if let Some(failure) = err
        .chain()
        .find_map(|cause| cause.downcast_ref::<ServiceShardAssignmentFailure>())
        .filter(|failure| failure.class() == ServiceShardAssignmentFailureClass::Retryable)
    {
        return Some(failure.to_string());
    }

    if workload_start_error_exhausted_attempts(err) {
        return Some("waiting for workload scheduling contention to clear".to_string());
    }

    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .and_then(|cause| match cause {
            SchedulingError::SnapshotMissing => {
                Some("waiting for scheduler snapshot convergence".to_string())
            }
            SchedulingError::TargetSchedulerViewMissing { target_node, .. } => Some(format!(
                "waiting for scheduler view from target node {target_node}"
            )),
            SchedulingError::NetworksBlocked { networks } => Some(format!(
                "waiting for required network specs to replicate: {}",
                format_scheduling_networks(networks)
            )),
            SchedulingError::LocalNetworksBlocked { task } => Some(format!(
                "waiting for local network specs before starting task '{task}'"
            )),
            SchedulingError::VolumeStorageBlocked { task } => Some(format!(
                "waiting for replicated volume storage before starting task '{task}'"
            )),
            _ => None,
        })
}

/// Render scheduling network identifiers for compact service status details.
fn format_scheduling_networks(networks: &[Uuid]) -> String {
    if networks.is_empty() {
        return "none".to_string();
    }
    networks
        .iter()
        .map(Uuid::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns true when a service launch failure should consume its failure budget.
pub(crate) fn workload_start_error_consumes_service_failure_budget(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<ServiceShardAssignmentFailure>()
            .is_some_and(|failure| failure.class() == ServiceShardAssignmentFailureClass::Capacity)
    }) {
        return true;
    }

    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::NoCapacityAcrossCluster
                    | SchedulingError::InsufficientCapacityForBatch
                    | SchedulingError::InsufficientCapacityOnTarget { .. }
            )
        })
}

/// Returns true when a service launch failure is deterministic for the current generation.
///
/// This is intentionally a positive allow-list. Unknown workload-start failures
/// can be caused by short-lived reservation contention or incomplete local
/// scheduling views, especially in tests and large deployments where many
/// targeted starts happen at once. Those cases should leave the service in
/// `Deploying` so the service loop can retry instead of prematurely marking the
/// generation failed.
pub(crate) fn workload_start_error_is_terminal_service_launch(err: &anyhow::Error) -> bool {
    if err.chain().any(|cause| {
        cause
            .downcast_ref::<ServiceShardAssignmentFailure>()
            .is_some_and(|failure| failure.class() == ServiceShardAssignmentFailureClass::Hard)
    }) {
        return true;
    }

    err.chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::PlacementConstraintsBlocked { .. }
                    | SchedulingError::RuntimeRequirementsBlocked { .. }
                    | SchedulingError::HostPortsBlocked { .. }
            )
        })
}

/// Classifies one coordinator-side shard error before sending it over RPC.
///
/// The coordinator has already accepted the request when this function is used.
/// Keeping the class separate from transport failure prevents the owner from
/// retrying deterministic scheduler rejections forever as if the RPC were lost.
pub(crate) fn classify_service_shard_assignment_failure(
    err: &anyhow::Error,
) -> ServiceShardAssignmentFailureClass {
    if state::is_volume_access_error(err) {
        return ServiceShardAssignmentFailureClass::Retryable;
    }
    if workload_start_error_exhausted_attempts(err) {
        return ServiceShardAssignmentFailureClass::Retryable;
    }

    if err
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::SnapshotMissing
                    | SchedulingError::TargetSchedulerViewMissing { .. }
                    | SchedulingError::NetworksBlocked { .. }
                    | SchedulingError::LocalNetworksBlocked { .. }
                    | SchedulingError::VolumeStorageBlocked { .. }
            )
        })
    {
        return ServiceShardAssignmentFailureClass::Retryable;
    }

    if err
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .is_some_and(|cause| {
            matches!(
                cause,
                SchedulingError::NoCapacityAcrossCluster
                    | SchedulingError::InsufficientCapacityForBatch
                    | SchedulingError::InsufficientCapacityOnTarget { .. }
            )
        })
    {
        return ServiceShardAssignmentFailureClass::Capacity;
    }

    ServiceShardAssignmentFailureClass::Hard
}

/// Pick a smaller scheduling retry budget for targeted starts so callers can fall back quickly.
fn scheduling_retry_max_attempts_for_intents(intents: &[planner::StartIntent]) -> usize {
    const DEFAULT_MAX_ATTEMPTS: usize = 30;
    const TARGETED_MAX_ATTEMPTS: usize = 8;

    if intents.iter().any(|intent| intent.target_node.is_some()) {
        TARGETED_MAX_ATTEMPTS
    } else {
        DEFAULT_MAX_ATTEMPTS
    }
}

/// Compute the retry backoff used while scheduling prerequisites are still converging.
fn scheduling_retry_backoff(attempt: usize) -> Duration {
    const BASE_MS: u64 = 200;
    const MAX_MS: u64 = 2_000;

    let exp = attempt.min(5) as u32;
    let backoff = BASE_MS.saturating_mul(1u64 << exp);
    Duration::from_millis(backoff.min(MAX_MS))
}

/// Removes the node's Docker bind sources after the last workload has been stopped.
pub(crate) fn cleanup_secret_runtime_roots_for_node(local_node_id: Uuid) {
    cleanup_secret_runtime_root(&crate::runtime::oci::docker::secret_staging_root(
        local_node_id,
    ));
}

/// Removes the stopped node's staging files while leaving sibling nodes' files in place.
fn cleanup_secret_runtime_root(root: &Path) {
    match fs::remove_dir_all(root) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => {
            warn!(target: "task", path = %root.display(), "remove secret staging root: {error}")
        }
    }
}

fn wrap_create_error(task_name: &str, err: RuntimeError) -> anyhow::Error {
    anyhow::Error::new(err).context(format!("runtime create failed for task {task_name}"))
}

fn wrap_existing_inspect_error(task_name: &str, err: RuntimeError) -> anyhow::Error {
    anyhow::Error::new(err).context(format!(
        "failed to inspect existing runtime instance for task {task_name} after name conflict"
    ))
}

fn wrap_start_error(task_name: &str, err: RuntimeError) -> anyhow::Error {
    anyhow::Error::new(err).context(format!("runtime start failed for task {task_name}"))
}

/// Matches one task identifier or prefix against a visible task-id set and returns a unique UUID.
pub(crate) fn match_task_id_prefix(
    raw: &str,
    ids: impl IntoIterator<Item = Uuid>,
) -> Result<Uuid, anyhow::Error> {
    let canonical_prefix = raw.trim().to_ascii_lowercase();
    let compact_prefix = canonical_prefix.replace('-', "");
    if compact_prefix.is_empty() {
        return Err(anyhow!("task id must not be empty"));
    }

    let mut matches = Vec::new();
    for id in ids {
        let full = id.to_string();
        let compact = full.replace('-', "");
        if full.starts_with(&canonical_prefix) || compact.starts_with(&compact_prefix) {
            matches.push(id);
        }
    }

    matches.sort_unstable();
    matches.dedup();

    match matches.len() {
        0 => Err(anyhow!(
            "unknown task id or prefix '{raw}'; use `mantissa tasks list --no-trunc` to inspect full ids"
        )),
        1 => Ok(matches[0]),
        _ => {
            let candidates = matches
                .iter()
                .map(Uuid::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            Err(anyhow!(
                "task id prefix '{raw}' is ambiguous; matches: {candidates}"
            ))
        }
    }
}

fn is_name_conflict(err: &RuntimeError) -> bool {
    err.status_code() == Some(409)
}

fn instance_already_running(err: &RuntimeError) -> bool {
    err.status_code() == Some(304)
}

fn instance_remove_in_progress(err: &RuntimeError) -> bool {
    err.status_code() == Some(409)
}

/// Local guard that clears the in-flight stop marker for a task when dropped.
struct StopTaskGuard {
    task_id: Uuid,
    inflight: Arc<AsyncMutex<HashSet<Uuid>>>,
}

impl Drop for StopTaskGuard {
    /// Releases the in-flight stop marker after the stop workflow returns.
    fn drop(&mut self) {
        if let Ok(mut inflight) = self.inflight.try_lock() {
            inflight.remove(&self.task_id);
            return;
        }
        let inflight = self.inflight.clone();
        let task_id = self.task_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                inflight.lock().await.remove(&task_id);
            });
        }
    }
}

/// Local guard that clears the in-flight reconcile marker for a task when dropped.
struct ReconcileTaskGuard {
    task_id: Uuid,
    inflight: Arc<AsyncMutex<HashSet<Uuid>>>,
}

impl Drop for ReconcileTaskGuard {
    /// Releases the in-flight reconcile marker after the reconcile workflow returns.
    fn drop(&mut self) {
        if let Ok(mut inflight) = self.inflight.try_lock() {
            inflight.remove(&self.task_id);
            return;
        }
        let inflight = self.inflight.clone();
        let task_id = self.task_id;
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                inflight.lock().await.remove(&task_id);
            });
        }
    }
}

/// Tell the NVIDIA container runtime which GPUs Docker reserved for this workload.
pub(super) fn append_nvidia_visible_devices(
    env_vars: &mut Option<zeroize::Zeroizing<Vec<String>>>,
    device_ids: &[String],
) {
    if device_ids.is_empty() {
        return;
    }

    let rendered = device_ids.join(",");
    let entry = format!("NVIDIA_VISIBLE_DEVICES={rendered}");

    match env_vars {
        Some(vars) => {
            if vars
                .iter()
                .any(|var| var.starts_with("NVIDIA_VISIBLE_DEVICES="))
            {
                return;
            }
            vars.push(entry);
        }
        None => {
            *env_vars = Some(zeroize::Zeroizing::new(vec![entry]));
        }
    }
}
