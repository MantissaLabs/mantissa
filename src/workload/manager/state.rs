mod session;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, anyhow};
use async_channel::Sender;
use chrono::{Duration as ChronoDuration, Utc};
use mantissa_store::uuid_key::UuidKey;
use rand::Rng;
use tokio::time::{Instant, sleep, timeout};
use tracing::{debug, warn};
use uuid::Uuid;

use crate::cluster::ClusterViewId;
use crate::gossip::Message;
use crate::network::types::{NetworkAttachmentState, NetworkAttachmentValue};
use crate::runtime::oci::docker;
use crate::runtime::set::RuntimeDiscoveredInstance;
use crate::runtime::types::{
    RuntimeError, RuntimeInfo, RuntimeInstanceRef, RuntimeListScope, RuntimeSupportContract,
    StartupDeadline,
};
use crate::scheduler::{
    GpuDeviceState, GpuReservationRequest, LeaseReservation, SchedulerError, SlotId,
    SlotReservationRequest, SlotState,
};
use crate::services::types::compute_service_id;
use crate::store::local::runtime::WorkloadRestart;
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::volumes::VolumeAccessError;
use crate::workload::model::{
    ExecutionPlatform, ServiceGenerationProgressRecord, WorkloadAdmissionGroupPhase,
    WorkloadAdmissionGroupRecord, WorkloadAdmissionState, WorkloadEvent, WorkloadOwner,
    WorkloadPhase, WorkloadRemoval, WorkloadServiceMetadata, WorkloadSpec, WorkloadStoreValue,
    WorkloadValue, compute_service_generation_progress_id,
    parse_workload_timestamp as parse_task_timestamp, select_best_admission_group_record,
    select_best_workload_value, select_removed_task_epoch, workload_event_id,
};
use crate::workload::types::{WorkloadLivenessProbe, WorkloadLivenessProbeKind};

use super::{
    LocalServiceReplica, LocalServiceRuntimeUsageSample, WorkloadManager,
    instance_remove_in_progress, launch::InstanceLaunchRequest,
    reservation::DEFAULT_PREPARED_LEASE_TTL_MS, spec_to_status, spec_to_value, value_to_spec,
};

/// A launch retains its selected backend together with that backend's prepared image input.
pub(super) struct PreparedLaunchImage {
    pub selected: crate::runtime::set::RuntimeSelection,
    pub image: crate::runtime::records::RuntimeImage,
    pub boot: Option<crate::images::PreparedBoot>,
    pub deadline: StartupDeadline,
}

/// Snapshot of instances currently known by the local runtime.
pub(super) struct RuntimeInventory {
    task_instances: HashMap<Uuid, RuntimeInstanceRef>,
    instance_ids: HashSet<RuntimeInstanceRef>,
    unavailable_backends: HashSet<String>,
}

impl RuntimeInventory {
    /// Indexes one fresh listing for running-task repair without another runtime request.
    fn from_instances<'a>(
        instances: impl IntoIterator<Item = &'a RuntimeDiscoveredInstance>,
    ) -> Self {
        let mut task_instances = HashMap::new();
        let mut instance_ids = HashSet::new();
        for instance in instances {
            if !WorkloadManager::instance_is_running(&instance.info) {
                continue;
            }
            let runtime = canonicalize_runtime_ref(&instance.runtime, &instance.info);
            instance_ids.insert(runtime.clone());
            if let Some(task_id) = WorkloadManager::runtime_workload_id(&instance.info) {
                task_instances.insert(task_id, runtime);
            }
        }

        Self {
            unavailable_backends: HashSet::new(),
            task_instances,
            instance_ids,
        }
    }

    /// Excludes another driver's instance when recovery already has a saved backend owner.
    fn matches_assignment(
        instance: &RuntimeDiscoveredInstance,
        workload: Option<&WorkloadValue>,
    ) -> bool {
        workload
            .and_then(|value| value.execution_assignment.as_ref())
            .is_none_or(|assignment| {
                assignment.contract.backend_kind.is_empty()
                    || assignment.contract.backend_kind == instance.runtime.backend_kind
            })
    }

    /// Excludes an instance being removed so later repair cannot adopt its old running state.
    fn remove(&mut self, instance: &RuntimeDiscoveredInstance) {
        let runtime = canonicalize_runtime_ref(&instance.runtime, &instance.info);
        self.instance_ids.remove(&runtime);
        if let Some(task_id) = WorkloadManager::runtime_workload_id(&instance.info)
            && self.task_instances.get(&task_id) == Some(&runtime)
        {
            self.task_instances.remove(&task_id);
        }
    }
}

/// Per-attempt timeout applied to one image pull request.
const IMAGE_PULL_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Maximum number of pull attempts before failing task startup.
const IMAGE_PULL_MAX_ATTEMPTS: usize = 3;
/// Base delay for pull retry backoff.
const IMAGE_PULL_RETRY_BASE_MS: u64 = 250;
/// Maximum bounded delay for pull retry backoff.
const IMAGE_PULL_RETRY_MAX_MS: u64 = 5_000;
/// Random jitter added to each pull retry delay.
const IMAGE_PULL_RETRY_JITTER_MS: u64 = 250;

/// Bounded labels used when recording outbound workload gossip generation.
struct WorkloadGossipMetricLabels {
    event: &'static str,
    representation: &'static str,
    owner: &'static str,
    phase: &'static str,
}

/// Classifies one workload event without using high-cardinality identifiers as labels.
fn workload_gossip_metric_labels(event: &WorkloadEvent) -> WorkloadGossipMetricLabels {
    match event {
        WorkloadEvent::UpsertSpec(spec) => WorkloadGossipMetricLabels {
            event: "upsert_spec",
            representation: "full_spec",
            owner: workload_owner_label(spec.owner.as_ref()),
            phase: workload_phase_label(&spec.state),
        },
        WorkloadEvent::UpsertStatus(status) => WorkloadGossipMetricLabels {
            event: "upsert_status",
            representation: "status",
            owner: workload_owner_label(status.owner.as_ref()),
            phase: workload_phase_label(&status.state),
        },
        WorkloadEvent::Remove { .. } => WorkloadGossipMetricLabels {
            event: "remove",
            representation: "remove",
            owner: "unknown",
            phase: "n/a",
        },
        WorkloadEvent::UpsertAdmissionGroup(_) => WorkloadGossipMetricLabels {
            event: "upsert_admission_group",
            representation: "admission_group",
            owner: "admission_group",
            phase: "n/a",
        },
        WorkloadEvent::UpsertServiceProgress(_) => WorkloadGossipMetricLabels {
            event: "upsert_service_progress",
            representation: "service_progress",
            owner: "service",
            phase: "aggregate",
        },
    }
}

/// Converts a workload owner into a bounded metrics label.
fn workload_owner_label(owner: Option<&WorkloadOwner>) -> &'static str {
    match owner {
        Some(WorkloadOwner::ServiceReplica(_)) => "service",
        Some(WorkloadOwner::JobAttempt(_)) => "job",
        Some(WorkloadOwner::AgentRun(_)) => "agent",
        Some(WorkloadOwner::Sandbox { .. }) => "sandbox",
        None => "none",
    }
}

/// Converts a workload lifecycle phase into a bounded metrics label.
fn workload_phase_label(phase: &WorkloadPhase) -> &'static str {
    match phase {
        WorkloadPhase::Pending => "pending",
        WorkloadPhase::Pulling => "pulling",
        WorkloadPhase::Creating => "creating",
        WorkloadPhase::VolumeUnavailable => "volume_unavailable",
        WorkloadPhase::Running => "running",
        WorkloadPhase::Paused => "paused",
        WorkloadPhase::Stopping => "stopping",
        WorkloadPhase::Stopped => "stopped",
        WorkloadPhase::Failed => "failed",
        WorkloadPhase::Exited(_) => "exited",
        WorkloadPhase::Unknown => "unknown",
    }
}

/// Returns true when routine service progress should wait for owner progress aggregation.
fn should_suppress_routine_service_gossip(event: &WorkloadEvent) -> bool {
    match event {
        WorkloadEvent::UpsertSpec(spec) => {
            is_routine_service_lifecycle_state(&spec.state, spec.owner.as_ref())
        }
        WorkloadEvent::UpsertStatus(status) => {
            is_routine_service_lifecycle_state(&status.state, status.owner.as_ref())
        }
        WorkloadEvent::Remove { .. }
        | WorkloadEvent::UpsertAdmissionGroup(_)
        | WorkloadEvent::UpsertServiceProgress(_) => false,
    }
}

/// Returns true for high-volume service states that should no longer fan out globally.
fn is_routine_service_lifecycle_state(
    state: &WorkloadPhase,
    owner: Option<&WorkloadOwner>,
) -> bool {
    matches!(owner, Some(WorkloadOwner::ServiceReplica(_)))
        && matches!(state, WorkloadPhase::Creating | WorkloadPhase::Running)
}

/// Borrowed fields needed to derive one compact service progress update.
struct ServiceProgressEventRef<'a> {
    task_id: Uuid,
    node_id: Uuid,
    node_name: &'a str,
    owner: &'a WorkloadServiceMetadata,
    state: &'a WorkloadPhase,
    reason: Option<&'a String>,
}

/// Returns the service-owned lifecycle payload carried by one workload event, if present.
fn service_progress_event_ref(event: &WorkloadEvent) -> Option<ServiceProgressEventRef<'_>> {
    match event {
        WorkloadEvent::UpsertSpec(spec) => Some(ServiceProgressEventRef {
            task_id: spec.id,
            node_id: spec.node_id,
            node_name: &spec.node_name,
            owner: spec.service_owner()?,
            state: &spec.state,
            reason: spec.phase_reason.as_ref(),
        }),
        WorkloadEvent::UpsertStatus(status) => Some(ServiceProgressEventRef {
            task_id: status.id,
            node_id: status.node_id,
            node_name: &status.node_name,
            owner: status.service_owner()?,
            state: &status.state,
            reason: status.phase_reason.as_ref(),
        }),
        WorkloadEvent::Remove { .. }
        | WorkloadEvent::UpsertAdmissionGroup(_)
        | WorkloadEvent::UpsertServiceProgress(_) => None,
    }
}

/// Returns true when one lifecycle phase should refresh service-level progress.
fn should_publish_service_progress_for_phase(phase: &WorkloadPhase) -> bool {
    matches!(
        phase,
        WorkloadPhase::Creating
            | WorkloadPhase::VolumeUnavailable
            | WorkloadPhase::Running
            | WorkloadPhase::Paused
            | WorkloadPhase::Stopping
            | WorkloadPhase::Stopped
            | WorkloadPhase::Failed
            | WorkloadPhase::Exited(_)
            | WorkloadPhase::Unknown
    )
}

impl WorkloadManager {
    /// Reconciles the inspected instance with the current workload attempt.
    ///
    /// Returns true to end this pass for a healthy workload, a terminal result,
    /// or a retry whose deadline is still pending.
    pub(super) async fn reconcile_recorded_running_task(
        &self,
        working: &mut WorkloadSpec,
    ) -> Result<bool, anyhow::Error> {
        if !matches!(working.state, WorkloadPhase::Running) {
            return Ok(false);
        }

        match self.inspect_runtime_for_task(working).await {
            Ok(observation) => {
                if let Some(instance) = observation.as_ref()
                    && working.sandbox_expiry().is_some()
                    && !super::launch::matches_sandbox_launch(working, &instance.info)
                {
                    return Err(self
                        .mark_task_failed(
                            working.clone(),
                            anyhow!("sandbox runtime identity changed"),
                        )
                        .await);
                }

                if let Some(instance_id) = observation.as_ref().and_then(live_runtime_ref) {
                    self.local_state
                        .local_instances
                        .lock()
                        .await
                        .insert(working.id, instance_id.clone());

                    return self.reconcile_liveness_probe(working, &instance_id).await;
                }

                let terminal = observation
                    .as_ref()
                    .and_then(|instance| RuntimeTerminal::from_inspect(&instance.info));
                let reason = terminal.as_ref().map_or_else(
                    || "running task instance missing locally".to_owned(),
                    RuntimeTerminal::reason,
                );
                let latest = self
                    .record_terminal_observation_for_current_launch(working, Some(reason))
                    .await?;
                if latest.node_id != self.local_node_id
                    || latest.task_epoch != working.task_epoch
                    || latest.launch_attempt != working.launch_attempt
                    || latest.state != WorkloadPhase::Running
                {
                    return Ok(true);
                }
                *working = latest;

                // A new instance would give clients an empty workspace under the same ID.
                if working.sandbox_expiry().is_some() {
                    self.mark_task_failed(
                        working.clone(),
                        anyhow!("sandbox helper exited or disappeared"),
                    )
                    .await;
                    return Ok(true);
                }

                let retry = if let Some(terminal) = terminal {
                    let retry = self.schedule_restart(working, terminal.failed())?;
                    if retry.is_none() {
                        match terminal {
                            RuntimeTerminal::Exited { code, detail } => {
                                crate::observability::metrics::record_runtime_task_exit(
                                    code, false,
                                );
                                self.mark_task_exited(working.clone(), code, detail).await;
                            }
                            RuntimeTerminal::Failed(reason) => {
                                self.mark_task_failed(working.clone(), anyhow!(reason))
                                    .await;
                            }
                        }

                        return Ok(true);
                    }

                    if let RuntimeTerminal::Exited { code, .. } = terminal {
                        crate::observability::metrics::record_runtime_task_exit(code, true);
                    }

                    retry
                } else {
                    None
                };

                if self.should_block_local_service_runtime(working) {
                    let reason = anyhow!(
                        "service task runtime restart suppressed while node {} is draining",
                        self.local_node_id
                    );
                    self.mark_task_failed(working.clone(), reason).await;

                    return Ok(true);
                }

                self.set_task_traffic_published(working.id, false).await?;
                if retry.is_none()
                    && working.execution_platform == ExecutionPlatform::MicroVm
                    && let Some(previous) = observation.map(|instance| instance.runtime)
                {
                    self.remove_instance_bounded(&previous, false, true, Duration::from_secs(10))
                        .await
                        .context("remove stopped microVM before replacement")?;
                    self.teardown_runtime_attachments(working.id, HashSet::new(), true)
                        .await?;
                }

                let mut next = working.clone();
                next.launch_attempt = next
                    .launch_attempt
                    .checked_add(1)
                    .context("workload launch attempts exhausted")?;
                next.phase_version = next.phase_version.saturating_add(1);
                next.state = WorkloadPhase::Pending;
                next.phase_reason = retry.map(|_| "waiting for workload restart".to_owned());
                next.phase_progress = None;
                next.updated_at = Utc::now().to_rfc3339();

                if !self.persist_launch_update(working, &next).await? {
                    if self
                        .try_load_spec(working.id)
                        .await?
                        .is_none_or(|latest| latest.task_epoch != working.task_epoch)
                    {
                        WorkloadRestart::remove(
                            &self.runtime.database,
                            working.id,
                            working.task_epoch,
                        )?;
                    }
                    return Ok(true);
                }

                *working = next;
                let reason = if retry.is_some() {
                    "exit_policy"
                } else {
                    "missing_instance"
                };
                crate::observability::metrics::record_runtime_restart(reason);
                if let Err(error) = self
                    .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(working.clone())))
                    .await
                {
                    warn!(
                        target: "task",
                        task = %working.id,
                        "failed to broadcast pending restart state: {error}"
                    );
                }

                Ok(retry.is_some_and(|retry| retry.ready_at_ms > super::unix_ms(Utc::now())))
            }
            Err(err) => {
                if working.execution_platform == ExecutionPlatform::MicroVm
                    && !working.networks.is_empty()
                {
                    self.withdraw_unreachable_guest_attachments(working.id)
                        .await?;
                }

                Err(anyhow::Error::from(err)
                    .context(format!("inspect running instance for task {}", working.id)))
            }
        }
    }

    /// Applies the configured local liveness probe to a running task when its interval expires.
    ///
    /// This keeps liveness enforcement local to the hosting runtime, with cached consecutive
    /// failure accounting so the reconcile loop does not `exec` on every tick.
    async fn reconcile_liveness_probe(
        &self,
        working: &mut WorkloadSpec,
        instance_id: &RuntimeInstanceRef,
    ) -> Result<bool, anyhow::Error> {
        let Some(probe) = working.liveness.clone() else {
            self.local_state
                .liveness_probes
                .lock()
                .await
                .remove(&working.id);
            return Ok(true);
        };
        match probe.kind {
            WorkloadLivenessProbeKind::Exec if probe.command.is_empty() => {
                crate::observability::metrics::record_liveness_probe_failure("exec", "malformed");
                self.local_state
                    .liveness_probes
                    .lock()
                    .await
                    .remove(&working.id);
                warn!(
                    target: "task",
                    task = %working.id,
                    "ignoring malformed exec liveness probe with empty command"
                );
                return Ok(true);
            }
            WorkloadLivenessProbeKind::Http | WorkloadLivenessProbeKind::Tcp if probe.port == 0 => {
                crate::observability::metrics::record_liveness_probe_failure(
                    liveness_probe_kind_label(probe.kind),
                    "malformed",
                );
                self.local_state
                    .liveness_probes
                    .lock()
                    .await
                    .remove(&working.id);
                warn!(
                    target: "task",
                    task = %working.id,
                    kind = ?probe.kind,
                    "ignoring malformed socket liveness probe with port 0"
                );
                return Ok(true);
            }
            _ => {}
        }

        if let Some(running_since) = parse_task_timestamp(&working.updated_at, &working.created_at)
        {
            let elapsed = Utc::now().signed_duration_since(running_since);
            if let Ok(elapsed) = elapsed.to_std()
                && elapsed < probe.start_period()
            {
                return Ok(true);
            }
        }

        let cached = {
            let guard = self.local_state.liveness_probes.lock().await;
            guard
                .get(&working.id)
                .copied()
                .filter(|entry| entry.launch_attempt == working.launch_attempt)
        };
        if let Some(entry) = cached
            && Instant::now().saturating_duration_since(entry.checked_at) < probe.interval()
        {
            return Ok(true);
        }

        let failure_reason = match self
            .execute_liveness_probe(working.id, instance_id, &probe)
            .await
        {
            Ok(()) => {
                let mut guard = self.local_state.liveness_probes.lock().await;
                guard.insert(
                    working.id,
                    super::LivenessProbeEntry {
                        launch_attempt: working.launch_attempt,
                        checked_at: Instant::now(),
                        consecutive_failures: 0,
                    },
                );
                return Ok(true);
            }
            Err(reason) => reason,
        };
        crate::observability::metrics::record_liveness_probe_failure(
            liveness_probe_kind_label(probe.kind),
            liveness_failure_reason(&failure_reason),
        );

        let next_failures = cached
            .map(|entry| entry.consecutive_failures)
            .unwrap_or_default()
            .saturating_add(1);
        {
            let mut guard = self.local_state.liveness_probes.lock().await;
            guard.insert(
                working.id,
                super::LivenessProbeEntry {
                    launch_attempt: working.launch_attempt,
                    checked_at: Instant::now(),
                    consecutive_failures: next_failures,
                },
            );
        }

        if next_failures < probe.failure_threshold() {
            warn!(
                target: "task",
                task = %working.id,
                failures = next_failures,
                threshold = probe.failure_threshold(),
                "{failure_reason}"
            );
            return Ok(true);
        }

        self.local_state
            .liveness_probes
            .lock()
            .await
            .remove(&working.id);
        self.local_state
            .local_instances
            .lock()
            .await
            .remove(&working.id);
        self.rollback_instance_launch(instance_id, "liveness probe failure")
            .await;
        if let Err(err) = self
            .record_terminal_observation_for_current_launch(working, Some(failure_reason.clone()))
            .await
        {
            warn!(
                target: "task",
                task = %working.id,
                "failed to persist liveness terminal observation: {err:#}"
            );
        }

        if let Ok(latest) = self.load_spec(working.id).await {
            *working = latest;
            if working.node_id != self.local_node_id {
                return Ok(true);
            }
            if !matches!(working.state, WorkloadPhase::Running) {
                return Ok(true);
            }
        }

        warn!(
            target: "task",
            task = %working.id,
            failures = next_failures,
            threshold = probe.failure_threshold(),
            "{failure_reason}; restarting task runtime"
        );
        crate::observability::metrics::record_runtime_restart("liveness_probe");
        working.phase_version = working.phase_version.saturating_add(1);
        working.state = WorkloadPhase::Pending;
        working.phase_reason = Some(failure_reason);
        working.phase_progress = None;
        working.updated_at = Utc::now().to_rfc3339();
        self.persist_spec(working).await?;
        if let Err(err) = self
            .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(working.clone())))
            .await
        {
            warn!(
                target: "task",
                task = %working.id,
                "failed to broadcast pending restart after liveness failure: {err}"
            );
        }
        Ok(false)
    }

    /// Executes the configured liveness probe using the transport selected by the task spec.
    async fn execute_liveness_probe(
        &self,
        task_id: Uuid,
        instance_id: &RuntimeInstanceRef,
        probe: &WorkloadLivenessProbe,
    ) -> Result<(), String> {
        match probe.kind {
            WorkloadLivenessProbeKind::Exec => {
                if !self
                    .runtime
                    .runtime_set
                    .capabilities_for_runtime(instance_id)
                    .map(|capabilities| capabilities.exec)
                    .unwrap_or(false)
                {
                    return Err(
                        "runtime backend does not support exec-based liveness probes".to_string(),
                    );
                }
                if probe.command.is_empty() {
                    return Err("liveness exec probe is missing a command".to_string());
                }
                match self
                    .runtime
                    .runtime_set
                    .exec_instance(instance_id, &probe.command, Some(probe.timeout()))
                    .await
                {
                    Ok(result) if matches!(result.exit_code, Some(0)) => Ok(()),
                    Ok(result) => match result.exit_code {
                        Some(code) => Err(format!("liveness probe exited with status code {code}")),
                        None => Err("liveness probe completed without an exit status".to_string()),
                    },
                    Err(RuntimeError::Timeout) => Err("liveness probe timed out".to_string()),
                    Err(RuntimeError::NotFound(_)) => {
                        Err("task instance disappeared while executing liveness probe".to_string())
                    }
                    Err(err) => Err(format!("liveness probe failed: {err}")),
                }
            }
            WorkloadLivenessProbeKind::Http => {
                let targets = self
                    .resolve_liveness_probe_targets(task_id, instance_id)
                    .await?;
                if targets.is_empty() {
                    return Err("liveness http probe has no local target address".to_string());
                }
                let path = probe.http_path().unwrap_or("/");
                if probe_liveness_http(&targets, probe.port, path, probe.timeout()).await {
                    Ok(())
                } else {
                    let targets = format_liveness_targets(&targets, probe.port);
                    Err(format!(
                        "liveness http probe failed for {targets} path {path}"
                    ))
                }
            }
            WorkloadLivenessProbeKind::Tcp => {
                let targets = self
                    .resolve_liveness_probe_targets(task_id, instance_id)
                    .await?;
                if targets.is_empty() {
                    return Err("liveness tcp probe has no local target address".to_string());
                }
                if probe_liveness_tcp(&targets, probe.port, probe.timeout()).await {
                    Ok(())
                } else {
                    let targets = format_liveness_targets(&targets, probe.port);
                    Err(format!("liveness tcp probe failed for {targets}"))
                }
            }
        }
    }

    /// Resolves local IP targets for HTTP/TCP liveness probes from runtime attachments first
    /// and Docker inspect fallback data second.
    async fn resolve_liveness_probe_targets(
        &self,
        task_id: Uuid,
        instance_id: &RuntimeInstanceRef,
    ) -> Result<Vec<IpAddr>, String> {
        let mut targets = BTreeSet::new();
        let attachments = self
            .networking
            .network_registry
            .list_attachments_for_task(task_id)
            .map_err(|err| {
                format!("failed to load task attachments for liveness probe: {err:#}")
            })?;
        for attachment in attachments {
            if attachment.node_id != self.local_node_id {
                continue;
            }
            if !matches!(
                attachment.state,
                NetworkAttachmentState::Ready | NetworkAttachmentState::Configuring
            ) {
                continue;
            }
            push_liveness_target(&mut targets, attachment.assigned_ip.as_deref());
        }
        if !targets.is_empty() {
            return Ok(targets.into_iter().collect());
        }

        let inspect = self
            .runtime
            .runtime_set
            .inspect_instance(instance_id)
            .await
            .map_err(|err| format!("failed to inspect task instance for liveness probe: {err}"))?;
        for endpoint in &inspect.network_endpoints {
            push_liveness_target(&mut targets, endpoint.ip_address.as_deref());
        }

        Ok(targets.into_iter().collect())
    }

    /// Ensures the provided task has non-empty slot assignments and that each slot is reserved
    /// for this local task before instance launch continues.
    ///
    /// This closes races where reconciliation starts from a slot-assigned snapshot but later
    /// reads a newer CRDT value with missing or mismatched scheduler ownership.
    async fn clear_task_lease_metadata(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        if spec.lease_id.is_none() && spec.lease_coordinator_node_id.is_none() {
            return Ok(spec.clone());
        }

        let mut cleared = spec.clone();
        cleared.lease_id = None;
        cleared.lease_coordinator_node_id = None;
        cleared.updated_at = Utc::now().to_rfc3339();

        if let Err(err) = self.persist_spec(&cleared).await {
            warn!(
                target: "task",
                task = %cleared.id,
                "failed to persist cleared task lease metadata: {err}"
            );
        } else if let Err(err) = self
            .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(cleared.clone())))
            .await
        {
            warn!(
                target: "task",
                task = %cleared.id,
                "failed to gossip cleared task lease metadata: {err}"
            );
        }

        Ok(cleared)
    }

    /// Commits a prepared scheduler lease for one pending local task before launch work begins.
    async fn ensure_task_lease_commit(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        let Some(lease_id) = spec.lease_id else {
            return Ok(spec.clone());
        };
        let coordinator_node_id = spec.lease_coordinator_node_id.ok_or_else(|| {
            anyhow!(
                "task {} ({}) carries lease {} without coordinator metadata",
                spec.name,
                spec.id,
                lease_id
            )
        })?;

        let snapshot = self
            .core
            .scheduler
            .snapshot()
            .await?
            .ok_or_else(|| anyhow!("scheduler snapshot unavailable"))?;

        let mut fully_committed = true;
        for slot_id in &spec.slot_ids {
            let slot = snapshot
                .slots
                .iter()
                .find(|slot| slot.slot_id == *slot_id)
                .ok_or_else(|| {
                    anyhow!(
                        "task {} ({}) references unknown scheduler slot {}",
                        spec.name,
                        spec.id,
                        slot_id
                    )
                })?;

            match &slot.state {
                SlotState::Reserved(reservation)
                    if reservation.owner == self.local_node_id
                        && reservation.task_id == Some(spec.id) => {}
                SlotState::Leased(lease)
                    if lease.lease_id == lease_id
                        && lease.coordinator_node_id == coordinator_node_id
                        && lease.task_id == spec.id =>
                {
                    fully_committed = false;
                }
                SlotState::Reserved(reservation) => {
                    return Err(anyhow!(
                        "task {} ({}) requires slot {} but it is reserved by {} ({:?})",
                        spec.name,
                        spec.id,
                        slot_id,
                        reservation.owner,
                        reservation.task_id
                    ));
                }
                SlotState::Leased(lease) => {
                    return Err(anyhow!(
                        "task {} ({}) lease {} does not match slot {} lease {}",
                        spec.name,
                        spec.id,
                        lease_id,
                        slot_id,
                        lease.lease_id
                    ));
                }
                SlotState::Free => {
                    fully_committed = false;
                }
            }
        }

        for device_id in &spec.gpu_device_ids {
            match &super::assigned_gpu(&snapshot, spec.id, device_id, &spec.gpu)?.state {
                GpuDeviceState::Reserved(reservation)
                    if reservation.owner == self.local_node_id
                        && reservation.task_id == Some(spec.id) => {}
                GpuDeviceState::Leased(lease)
                    if lease.lease_id == lease_id
                        && lease.coordinator_node_id == coordinator_node_id
                        && lease.task_id == spec.id =>
                {
                    fully_committed = false;
                }
                GpuDeviceState::Reserved(reservation) => {
                    return Err(anyhow!(
                        "task {} ({}) requires gpu device {} but it is reserved by {} ({:?})",
                        spec.name,
                        spec.id,
                        device_id,
                        reservation.owner,
                        reservation.task_id
                    ));
                }
                GpuDeviceState::Leased(lease) => {
                    return Err(anyhow!(
                        "task {} ({}) lease {} does not match gpu device {} lease {}",
                        spec.name,
                        spec.id,
                        lease_id,
                        device_id,
                        lease.lease_id
                    ));
                }
                GpuDeviceState::Free => {
                    fully_committed = false;
                }
            }
        }

        if !fully_committed {
            self.core
                .scheduler
                .commit_task_lease(
                    lease_id,
                    coordinator_node_id,
                    spec.id,
                    &spec.slot_ids,
                    &spec.gpu_device_ids,
                )
                .await
                .map_err(anyhow::Error::from)?;
        }

        self.clear_task_lease_metadata(spec).await
    }

    /// Reclaim a task's saved slots and GPUs together before launch. A task
    /// that lost a GPU must not restart with another task's device.
    pub(super) async fn ensure_task_reservations(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<(), anyhow::Error> {
        if spec.slot_ids.is_empty() {
            return Err(anyhow!(
                "task {} ({}) missing scheduler slot assignments",
                spec.name,
                spec.id
            ));
        }

        anyhow::ensure!(
            crate::gpu::valid_gpu_bindings(
                spec.execution_platform,
                spec.gpu.count,
                &spec.gpu_device_ids,
            ),
            "task {} has invalid GPU assignments for {} execution",
            spec.id,
            spec.execution_platform.as_str()
        );

        let mut unique_slots = HashSet::with_capacity(spec.slot_ids.len());
        for slot_id in &spec.slot_ids {
            if !unique_slots.insert(*slot_id) {
                return Err(anyhow!(
                    "task {} ({}) has duplicate scheduler slot assignment {}",
                    spec.name,
                    spec.id,
                    slot_id
                ));
            }
        }

        const MAX_ATTEMPTS: usize = 10;
        for _ in 0..MAX_ATTEMPTS {
            let snapshot = self
                .core
                .scheduler
                .snapshot()
                .await?
                .ok_or_else(|| anyhow!("scheduler snapshot unavailable"))?;

            if let Some(assignment) = &spec.execution_assignment {
                self.runtime.runtime_set.validate_assignment(assignment)?;
                anyhow::ensure!(
                    assignment.resources.application_cpu_millis == spec.cpu_millis
                        && assignment.resources.application_memory_bytes == spec.memory_bytes,
                    "saved execution assignment has different application limits"
                );
                let capacity = snapshot
                    .slots
                    .iter()
                    .filter(|slot| spec.slot_ids.contains(&slot.slot_id))
                    .try_fold((0u64, 0u64), |(cpu, memory), slot| {
                        Some((
                            cpu.checked_add(slot.capacity.cpu_millis)?,
                            memory.checked_add(slot.capacity.memory_bytes)?,
                        ))
                    })
                    .ok_or_else(|| anyhow!("assigned slot capacity overflow"))?;
                anyhow::ensure!(
                    capacity.0 >= assignment.resources.reserved_cpu_millis
                        && capacity.1 >= assignment.resources.reserved_memory_bytes,
                    "assigned slots do not cover the saved runtime reservation"
                );
            }

            let mut requests = Vec::new();
            for slot_id in &spec.slot_ids {
                let slot = snapshot
                    .slots
                    .iter()
                    .find(|slot| slot.slot_id == *slot_id)
                    .ok_or_else(|| {
                        anyhow!(
                            "task {} ({}) references unknown scheduler slot {}",
                            spec.name,
                            spec.id,
                            slot_id
                        )
                    })?;

                match &slot.state {
                    SlotState::Reserved(reservation)
                        if reservation.owner == self.local_node_id
                            && reservation.task_id == Some(spec.id) => {}
                    SlotState::Leased(LeaseReservation {
                        lease_id,
                        coordinator_node_id,
                        task_id,
                        ..
                    }) if spec.lease_id == Some(*lease_id)
                        && spec.lease_coordinator_node_id == Some(*coordinator_node_id)
                        && *task_id == spec.id => {}
                    SlotState::Free => requests.push(SlotReservationRequest {
                        slot_id: *slot_id,
                        owner: self.local_node_id,
                        task_id: Some(spec.id),
                        group_id: spec.admission_group_id,
                    }),
                    SlotState::Leased(lease) => {
                        return Err(anyhow!(
                            "task {} ({}) requires slot {} but it is leased by coordinator {} for task {}",
                            spec.name,
                            spec.id,
                            slot_id,
                            lease.coordinator_node_id,
                            lease.task_id
                        ));
                    }
                    SlotState::Reserved(reservation) => {
                        return Err(anyhow!(
                            "task {} ({}) requires slot {} but it is reserved by {} ({:?})",
                            spec.name,
                            spec.id,
                            slot_id,
                            reservation.owner,
                            reservation.task_id
                        ));
                    }
                }
            }

            let mut gpu_requests = Vec::new();
            for device_id in &spec.gpu_device_ids {
                match &super::assigned_gpu(&snapshot, spec.id, device_id, &spec.gpu)?.state {
                    GpuDeviceState::Free => gpu_requests.push(GpuReservationRequest {
                        device_id: device_id.clone(),
                        owner: self.local_node_id,
                        task_id: Some(spec.id),
                        group_id: spec.admission_group_id,
                    }),
                    GpuDeviceState::Reserved(reservation)
                        if reservation.owner == self.local_node_id
                            && reservation.task_id == Some(spec.id) => {}

                    // The task's lease must already be committed before launch.
                    GpuDeviceState::Reserved(_) | GpuDeviceState::Leased(_) => {
                        return Err(anyhow!(
                            "GPU {device_id} is unavailable for task {}",
                            spec.id
                        ));
                    }
                }
            }

            if requests.is_empty() && gpu_requests.is_empty() {
                return Ok(());
            }

            match self
                .core
                .scheduler
                .reserve_resources(snapshot.version, requests, gpu_requests)
                .await
            {
                Ok(_) => return Ok(()),
                Err(SchedulerError::SnapshotMismatch { .. })
                | Err(SchedulerError::SlotsUnavailable { .. })
                | Err(SchedulerError::UnknownSlots { .. })
                | Err(SchedulerError::GpuDevicesUnavailable { .. })
                | Err(SchedulerError::UnknownGpuDevices { .. }) => continue,
                Err(err) => return Err(anyhow::anyhow!(err)),
            }
        }

        Err(anyhow!(
            "failed to ensure scheduler reservations for task {} ({}) after retries",
            spec.name,
            spec.id
        ))
    }

    /// Persists one task snapshot in the backing store.
    pub(super) async fn persist_spec(&self, spec: &WorkloadSpec) -> Result<(), anyhow::Error> {
        let value = spec_to_value(spec);
        self.persist_value(spec.id, &value).await
    }

    /// Persists one task CRDT value in the backing store after local or remote merge decisions.
    pub(super) async fn persist_value(
        &self,
        task_id: Uuid,
        value: &WorkloadValue,
    ) -> Result<(), anyhow::Error> {
        self.persist_value_in_view(task_id, value, None).await
    }

    /// Checks the target's saved view before a direct assignment changes the workload row.
    pub(super) async fn persist_value_in_view(
        &self,
        task_id: Uuid,
        value: &WorkloadValue,
        assignment_view: Option<ClusterViewId>,
    ) -> Result<(), anyhow::Error> {
        let mut removed_through_epoch = None;
        let mut sandbox_stopped = false;
        let changed = self
            .core
            .store
            .update_value_checked(
                &UuidKey::from(task_id),
                |snapshot| {
                    removed_through_epoch = snapshot
                        .and_then(|snapshot| select_removed_task_epoch(snapshot.as_slice()));
                    if removed_through_epoch.is_some_and(|removed| value.task_epoch <= removed) {
                        return None;
                    }

                    // A stop can commit between the final startup check and this
                    // transaction. Never reopen command admission in that window.
                    if matches!(value.owner, Some(WorkloadOwner::Sandbox { .. }))
                        && !matches!(
                            value.state,
                            WorkloadPhase::Stopping | WorkloadPhase::Stopped
                        )
                        && let Some(current) =
                            snapshot.and_then(|rows| select_best_workload_value(rows.as_slice()))
                        && matches!(
                            current.state,
                            WorkloadPhase::Stopping | WorkloadPhase::Stopped
                        )
                    {
                        sandbox_stopped = true;
                        return None;
                    }

                    Some(WorkloadStoreValue::from(value.clone()))
                },
                |tx| {
                    if let Some(view) = assignment_view {
                        ClusterViewStore::require_write_view(tx, view)?;
                    }

                    if let Some(expiry) =
                        value.owner.as_ref().and_then(WorkloadOwner::sandbox_expiry)
                    {
                        crate::store::local::sandboxes::assign(
                            tx,
                            task_id,
                            value.node_id,
                            value.task_epoch,
                            expiry,
                        )?;
                    }
                    Ok(())
                },
            )
            .await
            .map_err(|error| anyhow::Error::new(*error).context("task upsert failed"))?;

        if sandbox_stopped {
            return Err(anyhow!(
                "sandbox {task_id} has already stopped accepting work"
            ));
        }
        if !changed && let Some(removed_epoch) = removed_through_epoch {
            return Err(anyhow!(
                "task {task_id} assignment epoch {} was removed through epoch {removed_epoch}",
                value.task_epoch
            ));
        }

        Ok(())
    }

    /// Saves workload coordination metadata under the same view check as task rows.
    pub(super) async fn persist_workload_record_in_view(
        &self,
        id: Uuid,
        value: WorkloadStoreValue,
        view: Option<ClusterViewId>,
    ) -> Result<(), anyhow::Error> {
        self.core
            .store
            .update_value_checked(
                &UuidKey::from(id),
                |_| Some(value),
                |tx| {
                    view.map_or(Ok(()), |view| {
                        ClusterViewStore::require_write_view(tx, view)
                    })
                },
            )
            .await
            .map_err(|error| anyhow::Error::new(*error).context("save workload metadata"))?;

        Ok(())
    }

    /// Computes the next task assignment epoch for the provided ownership/slot tuple.
    pub(super) async fn next_task_epoch_for_assignment(
        &self,
        id: Uuid,
        node_id: Uuid,
        slot_ids: &[SlotId],
    ) -> Result<u64, anyhow::Error> {
        let key = UuidKey::from(id);
        let snapshot = self
            .core
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow::anyhow!("task lookup failed for assignment epoch: {e}"))?;

        let Some(snapshot) = snapshot else {
            return Ok(0);
        };
        let removed_epoch = select_removed_task_epoch(snapshot.as_slice());
        let Some(current) = select_best_workload_value(snapshot.as_slice()) else {
            return Ok(removed_epoch.map_or(0, |epoch| epoch.saturating_add(1)));
        };
        let max_epoch = snapshot
            .as_slice()
            .iter()
            .filter_map(WorkloadStoreValue::workload)
            .map(|value| value.task_epoch)
            .max()
            .unwrap_or(current.task_epoch)
            .max(removed_epoch.unwrap_or(0));

        // Split/merge can leave concurrent values for the same task id on different owners.
        // Reusing the selected winner's epoch would let stale owners keep publishing status for
        // the same task id, so any conflicting assignment in the full snapshot forces a cutover.
        if snapshot
            .as_slice()
            .iter()
            .filter_map(WorkloadStoreValue::workload)
            .any(|value| value.node_id != node_id || value.slot_ids.as_slice() != slot_ids)
        {
            Ok(max_epoch.saturating_add(1))
        } else {
            Ok(max_epoch)
        }
    }

    /// Persists a batch of task snapshots in one durable transaction.
    pub(super) async fn persist_specs_batch(
        &self,
        specs: &[WorkloadSpec],
    ) -> Result<(), anyhow::Error> {
        self.persist_specs_batch_in_view(specs, None).await
    }

    /// Checks the coordinator's saved view before publishing any row for remote assignments.
    pub(super) async fn persist_specs_batch_in_view(
        &self,
        specs: &[WorkloadSpec],
        assignment_view: Option<ClusterViewId>,
    ) -> Result<(), anyhow::Error> {
        if specs.is_empty() {
            return Ok(());
        }

        let entries: Vec<_> = specs
            .iter()
            .map(|spec| {
                (
                    UuidKey::from(spec.id),
                    WorkloadStoreValue::from(spec_to_value(spec)),
                )
            })
            .collect();

        let mut rejected = None;
        let accepted = self
            .core
            .store
            .upsert_many_if_checked(
                entries,
                |_, snapshot, value| {
                    let Some(value) = value.workload() else {
                        return true;
                    };
                    let removed_epoch = snapshot
                        .and_then(|snapshot| select_removed_task_epoch(snapshot.as_slice()));
                    if let Some(removed_epoch) = removed_epoch
                        && value.task_epoch <= removed_epoch
                    {
                        rejected = Some((value.id, value.task_epoch, removed_epoch));
                        return false;
                    }
                    true
                },
                |tx| {
                    if let Some(view) = assignment_view {
                        ClusterViewStore::require_write_view(tx, view)?;
                    }

                    for spec in specs {
                        if let Some(expiry) = spec.sandbox_expiry() {
                            crate::store::local::sandboxes::assign(
                                tx,
                                spec.id,
                                spec.node_id,
                                spec.task_epoch,
                                expiry,
                            )?;
                        }
                    }
                    Ok(())
                },
            )
            .await
            .map_err(|error| anyhow::Error::new(*error).context("task batch upsert failed"))?;

        if !accepted && let Some((task_id, task_epoch, removed_epoch)) = rejected {
            return Err(anyhow!(
                "task {task_id} assignment epoch {task_epoch} was removed through epoch {removed_epoch}"
            ));
        }

        Ok(())
    }

    /// Records a task removal unless a newer assignment is already stored.
    pub(super) async fn remove_spec_through_epoch(
        &self,
        id: Uuid,
        removed_through_epoch: u64,
    ) -> Result<bool, anyhow::Error> {
        let key = UuidKey::from(id);
        let mut newer_epoch = None;
        let mut already_removed = false;
        let changed = self
            .core
            .store
            .update_value(&key, |snapshot| {
                if let Some(current) =
                    snapshot.and_then(|snapshot| select_best_workload_value(snapshot.as_slice()))
                    && current.task_epoch > removed_through_epoch
                {
                    newer_epoch = Some(current.task_epoch);
                    return None;
                }

                if snapshot
                    .and_then(|snapshot| select_removed_task_epoch(snapshot.as_slice()))
                    .is_some_and(|stored| stored >= removed_through_epoch)
                {
                    already_removed = true;
                    return None;
                }

                Some(
                    WorkloadRemoval {
                        id,
                        task_epoch: removed_through_epoch,
                    }
                    .into(),
                )
            })
            .await
            .map_err(|e| anyhow::anyhow!("task remove failed: {e}"))?;

        if newer_epoch.is_some() {
            return Ok(false);
        }
        debug_assert!(changed || already_removed);
        WorkloadRestart::remove(&self.runtime.database, id, removed_through_epoch)?;
        self.evict_cached_spec(id);
        Ok(true)
    }

    /// Updates one task lifecycle state/phase snapshot and gossips it when changed.
    ///
    /// Repeated in-flight progress changes remain locally persisted on the owner, but they are
    /// not broadcast as new logical gossip updates once the task is already in `Pulling` or
    /// `Creating`. Only lifecycle transitions are cluster-visible. The dirty gossip buffer keeps
    /// the latest transition for a few fanout rounds so it reaches more peers.
    pub(super) async fn update_task_phase(
        &self,
        task_id: Uuid,
        state: WorkloadPhase,
        phase_reason: Option<String>,
        phase_progress: Option<String>,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        let mut spec = self.load_spec(task_id).await?;
        let next_reason = phase_reason.filter(|value| !value.trim().is_empty());
        let next_progress = phase_progress.filter(|value| !value.trim().is_empty());

        // Ignore stale provisioning updates once the task has advanced to running/teardown states.
        // This prevents out-of-order pull retries from overriding a newer Running snapshot.
        if is_stale_phase_regression(&spec.state, &state) {
            debug!(
                target: "task",
                task = %task_id,
                current = ?spec.state,
                requested = ?state,
                "ignoring stale task phase regression"
            );
            return Ok(spec);
        }

        if spec.state == state
            && spec.phase_reason == next_reason
            && spec.phase_progress == next_progress
        {
            return Ok(spec);
        }

        let state_changed = spec.state != state;
        if state_changed {
            spec.phase_version = spec.phase_version.saturating_add(1);
            if matches!(state, WorkloadPhase::Pulling)
                && self
                    .restart_for_launch(task_id, spec.task_epoch, spec.launch_attempt)?
                    .is_none()
            {
                // Pulling marks the start of one concrete launch attempt.
                spec.launch_attempt = spec.launch_attempt.saturating_add(1);
            }
        }
        spec.state = state;
        spec.phase_reason = next_reason;
        spec.phase_progress = next_progress;
        spec.updated_at = Utc::now().to_rfc3339();
        self.persist_spec(&spec).await?;
        if should_gossip_task_phase_update(state_changed, &spec.state) {
            let event = if state_changed {
                WorkloadEvent::UpsertSpec(Box::new(spec.clone()))
            } else {
                WorkloadEvent::UpsertStatus(Box::new(spec_to_status(&spec)))
            };
            if let Err(err) = self.enqueue_gossip_best_effort(event).await {
                warn!(
                    target: "task",
                    task = %task_id,
                    "failed to record task phase gossip: {err}"
                );
            }
        }
        Ok(spec)
    }

    /// Records a terminal runtime observation for the task's current launch attempt.
    ///
    /// Service controllers count one result per launch, even if reconciliation inspects it again.
    pub(super) async fn record_terminal_observation_for_current_launch(
        &self,
        current: &WorkloadSpec,
        reason: Option<String>,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        let task_id = current.id;
        let spec = self.load_spec(task_id).await?;
        if spec.task_epoch != current.task_epoch
            || spec.launch_attempt != current.launch_attempt
            || spec.node_id != current.node_id
            || spec.state != WorkloadPhase::Running
            || spec.last_terminal_observed_launch == Some(spec.launch_attempt)
        {
            return Ok(spec);
        }

        let mut next = spec.clone();
        next.phase_version = next.phase_version.saturating_add(1);
        next.last_terminal_observed_launch = Some(next.launch_attempt);
        next.phase_reason = reason.filter(|value| !value.trim().is_empty());
        next.phase_progress = None;
        next.updated_at = Utc::now().to_rfc3339();
        if !self.persist_launch_update(&spec, &next).await? {
            return self.load_spec(task_id).await;
        }

        if let Err(err) = self
            .enqueue_gossip_best_effort(WorkloadEvent::UpsertStatus(Box::new(spec_to_status(
                &next,
            ))))
            .await
        {
            warn!(
                target: "task",
                task = %task_id,
                "failed to record terminal observation gossip: {err}"
            );
        }
        Ok(next)
    }

    /// Reuses only previously authorized bytes and otherwise pulls the saved immutable manifest.
    pub(super) async fn pull_image_for_task(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<PreparedLaunchImage, anyhow::Error> {
        use crate::runtime::records::RuntimeImage;

        let task_id = spec.id;
        let requirements = runtime_requirements(spec);
        let selected = self.runtime.runtime_set.select(&requirements)?;
        let deadline = selected.startup_deadline()?;
        let resolved = spec.resolved_execution.as_ref();
        anyhow::ensure!(
            !self.runtime.images.requires_resolution() || resolved.is_some(),
            "accepted workload has no immutable image choices"
        );

        if spec.execution_platform == ExecutionPlatform::MicroVm {
            // Only the in-memory backend can run synthetic images without boot files.
            #[cfg(feature = "testkit")]
            if resolved.is_none()
                && selected.backend_kind()
                    == crate::runtime::testing::IN_MEMORY_RUNTIME_BACKEND_KIND
            {
                return Ok(PreparedLaunchImage {
                    selected,
                    image: crate::runtime::testing::InMemoryRuntimeBackend::vm_image(&spec.image)?,
                    boot: None,
                    deadline,
                });
            }

            let resolved =
                resolved.ok_or_else(|| anyhow!("microVM application image is unresolved"))?;
            let platform = spec
                .execution_assignment
                .as_ref()
                .and_then(|assignment| assignment.platform.as_ref())
                .ok_or_else(|| anyhow!("microVM application has no selected platform"))?;
            self.update_task_phase(
                task_id,
                WorkloadPhase::Pulling,
                Some("pulling microVM boot files".into()),
                None,
            )
            .await?;
            let boot = deadline
                .run(
                    "pulling microVM boot files",
                    self.runtime.images.prepare_boot(
                        resolved
                            .boot_bundle_reference
                            .as_deref()
                            .ok_or_else(|| anyhow!("microVM boot reference is unresolved"))?,
                        platform
                            .boot_manifest_digest
                            .as_deref()
                            .ok_or_else(|| anyhow!("microVM boot manifest is unresolved"))?,
                    ),
                )
                .await??;

            let base = deadline
                .run(
                    "pulling and preparing the application image",
                    self.prepare_microvm_application(spec, resolved),
                )
                .await??;

            return Ok(PreparedLaunchImage {
                selected,
                image: RuntimeImage::Prepared(base.into()),
                boot: Some(boot),
                deadline,
            });
        }

        let source = resolved
            .map(|resolved| resolved.runtime_image(spec.execution_assignment.as_ref()))
            .unwrap_or_else(|| spec.image.clone());
        let image = self.runtime.images.docker_pull_reference(&source)?;
        let mut auth = if resolved.is_none() {
            self.resolve_docker_pull_auth(&source, spec.registry_auth.as_ref())
                .await?
        } else {
            None
        };

        if selected.image_present(&image).await.unwrap_or(false) {
            return Ok(PreparedLaunchImage {
                selected,
                image: RuntimeImage::Oci(image),
                boot: None,
                deadline,
            });
        }
        if resolved.is_some() {
            auth = self
                .resolve_docker_pull_auth(&source, spec.registry_auth.as_ref())
                .await?;
        }

        let _permit = self
            .runtime
            .pull_limiter
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("image pull limiter closed"))?;

        let mut last_error: Option<anyhow::Error> = None;

        for attempt in 1..=IMAGE_PULL_MAX_ATTEMPTS {
            // The first pull reuses the registry credentials validated above.
            // On retry, refresh a managed login or reload the external secret
            // in case its owner rotated the credentials.
            if attempt > 1 {
                auth = self
                    .resolve_docker_pull_auth(&source, spec.registry_auth.as_ref())
                    .await?;
            }

            let _ = self
                .update_task_phase(
                    task_id,
                    WorkloadPhase::Pulling,
                    Some("pulling image".to_string()),
                    Some(format!("{attempt}/{IMAGE_PULL_MAX_ATTEMPTS}")),
                )
                .await;

            match timeout(
                IMAGE_PULL_TIMEOUT,
                selected.pull_image(&image, auth.as_ref()),
            )
            .await
            {
                Ok(Ok(())) => {
                    return Ok(PreparedLaunchImage {
                        selected,
                        image: RuntimeImage::Oci(image),
                        boot: None,
                        deadline,
                    });
                }
                Ok(Err(err)) => {
                    last_error = Some(anyhow::Error::new(err));
                }
                Err(elapsed) => {
                    last_error = Some(anyhow!(
                        "image pull timeout after {:?}: {elapsed}",
                        IMAGE_PULL_TIMEOUT
                    ));
                }
            }

            if attempt < IMAGE_PULL_MAX_ATTEMPTS {
                let backoff = image_pull_retry_backoff(attempt);
                let _ = self
                    .update_task_phase(
                        task_id,
                        WorkloadPhase::Pulling,
                        Some("pull retry backoff".to_string()),
                        Some(format!("{attempt}/{IMAGE_PULL_MAX_ATTEMPTS}")),
                    )
                    .await;
                sleep(backoff).await;
            }
        }

        Err(last_error
            .unwrap_or_else(|| anyhow!("image pull failed without detailed error"))
            .context(format!("runtime image pull failed for image {image}")))
    }

    /// Reports image worker progress while sharing the caller's application preparation wait.
    async fn prepare_microvm_application(
        &self,
        spec: &WorkloadSpec,
        resolved: &crate::workload::execution::ResolvedExecution,
    ) -> anyhow::Result<crate::runtime::records::PreparedImage> {
        if let Some(image) = self.runtime.images.cached_application(resolved).await? {
            return Ok(image);
        }

        let credentials = self
            .resolve_registry_auth(spec.registry_auth.as_ref(), &resolved.source_reference)
            .await?;
        let (stages, mut progress) =
            tokio::sync::watch::channel(crate::images::PreparationPhase::Downloading);
        let preparation =
            self.runtime
                .images
                .prepare_application(resolved, credentials, Some(stages));
        tokio::pin!(preparation);
        let mut reporting = true;

        loop {
            tokio::select! {
                result = &mut preparation => return Ok(result?),
                changed = progress.changed(), if reporting => {
                    reporting = changed.is_ok();
                    if reporting {
                        let stage = *progress.borrow_and_update();
                        let _ = self.update_task_phase(
                            spec.id,
                            WorkloadPhase::Pulling,
                            Some(stage.description().into()),
                            None,
                        ).await;
                    }
                }
            }
        }
    }

    /// Returns the shared outbound queue used by workload lifecycle updates.
    pub(super) fn tx(&self) -> Sender<Message> {
        self.core.tx.clone()
    }

    /// Publishes the compact service progress record implied by one service-owned lifecycle event.
    async fn publish_service_progress_for_event(
        &self,
        event: &WorkloadEvent,
    ) -> Result<(), anyhow::Error> {
        let Some(progress_event) = service_progress_event_ref(event) else {
            return Ok(());
        };
        if !should_publish_service_progress_for_phase(progress_event.state) {
            return Ok(());
        }

        let service_id = compute_service_id(&progress_event.owner.service_name);
        let timestamp = Utc::now().to_rfc3339();
        let update = self
            .update_service_progress_tracker(progress_event, service_id, timestamp)
            .await;

        self.remove_stale_service_progress_records(update.stale_progress_ids)
            .await?;

        let Some(progress) = update.record else {
            return Ok(());
        };

        self.core
            .store
            .upsert(
                &UuidKey::from(progress.id),
                WorkloadStoreValue::from(progress.clone()),
            )
            .await
            .map_err(|e| anyhow!("service progress upsert failed: {e}"))?;

        // Progress remains on the normal gossip path. Workload MST sync provides
        // eventual repair without adding another targeted pull for every phase change.
        self.buffer_gossip_event_unsuppressed(
            WorkloadEvent::UpsertServiceProgress(Box::new(progress)),
            None,
        )
        .await;

        Ok(())
    }

    /// Removes compact progress rows that fell out of the local generation retention window.
    ///
    /// Progress cleanup does not need workload gossip. These rows are deterministic CRDT keys, so
    /// a local tombstone is enough for workload MST sync to repair peers that still have the old
    /// generation's compact aggregate.
    pub(super) async fn remove_stale_service_progress_records(
        &self,
        progress_ids: Vec<Uuid>,
    ) -> Result<(), anyhow::Error> {
        for progress_id in progress_ids {
            self.core
                .store
                .remove(&UuidKey::from(progress_id))
                .await
                .map_err(|e| anyhow!("stale service progress remove failed: {e}"))?;
        }
        Ok(())
    }

    /// Updates local service progress counts and returns rows to persist or delete.
    async fn update_service_progress_tracker(
        &self,
        progress_event: ServiceProgressEventRef<'_>,
        service_id: Uuid,
        timestamp: String,
    ) -> super::ServiceProgressTrackerUpdate {
        let progress_id = compute_service_generation_progress_id(
            service_id,
            progress_event.owner.service_epoch,
            progress_event.node_id,
        );
        let mut tracker = self.local_state.service_progress.lock().await;
        let latest_key = (service_id, progress_event.node_id);
        let latest_epoch = {
            let entry = tracker
                .latest_epochs
                .entry(latest_key)
                .or_insert(progress_event.owner.service_epoch);
            *entry = (*entry).max(progress_event.owner.service_epoch);
            *entry
        };

        if progress_event
            .owner
            .service_epoch
            .saturating_add(super::SERVICE_PROGRESS_RETAIN_GENERATIONS)
            < latest_epoch
        {
            tracker.tasks.remove(&progress_event.task_id);
            let stale_progress_ids =
                Self::prune_stale_service_progress_records(&mut tracker, latest_key, latest_epoch);
            return super::ServiceProgressTrackerUpdate {
                record: None,
                stale_progress_ids,
            };
        }

        let task_progress_already_recorded = tracker
            .tasks
            .get(&progress_event.task_id)
            .is_some_and(|existing| {
                existing.progress_id == progress_id && &existing.state == progress_event.state
            });
        let previous_record = task_progress_already_recorded
            .then(|| tracker.records.get(&progress_id).cloned())
            .flatten();

        if let Some(previous) = tracker.tasks.remove(&progress_event.task_id)
            && let Some(record) = tracker.records.get_mut(&previous.progress_id)
        {
            Self::adjust_service_progress_count(record, &previous.state, false);
            Self::clear_service_progress_detail_if_healthy(record);
        }

        let updated = {
            let record = tracker.records.entry(progress_id).or_insert_with(|| {
                ServiceGenerationProgressRecord::new(
                    service_id,
                    progress_event.owner.service_name.clone(),
                    progress_event.owner.service_epoch,
                    progress_event.node_id,
                    progress_event.node_name.to_string(),
                    timestamp.clone(),
                )
            });

            Self::adjust_service_progress_count(record, progress_event.state, true);
            record.updated_at = timestamp;
            record.node_name = progress_event.node_name.to_string();
            if let Some(detail) =
                Self::service_progress_detail_for_state(progress_event.state, progress_event.reason)
            {
                record.detail = Some(detail);
            } else {
                Self::clear_service_progress_detail_if_healthy(record);
            }

            record.clone()
        };

        tracker.tasks.insert(
            progress_event.task_id,
            super::ServiceProgressTaskEntry {
                progress_id,
                state: progress_event.state.clone(),
            },
        );

        let stale_progress_ids =
            Self::prune_stale_service_progress_records(&mut tracker, latest_key, latest_epoch);

        if previous_record
            .as_ref()
            .is_some_and(|previous| Self::service_progress_match(previous, &updated))
        {
            if let Some(previous) = previous_record {
                tracker.records.insert(progress_id, previous);
            }
            return super::ServiceProgressTrackerUpdate {
                record: None,
                stale_progress_ids,
            };
        }

        super::ServiceProgressTrackerUpdate {
            record: Some(updated),
            stale_progress_ids,
        }
    }

    /// Returns true when two compact progress rows match after excluding timestamp fields.
    ///
    /// Timestamps are excluded so duplicate progress observations do not refresh durable rows,
    /// change MST roots, and trigger another sync round.
    pub(super) fn service_progress_match(
        left: &ServiceGenerationProgressRecord,
        right: &ServiceGenerationProgressRecord,
    ) -> bool {
        left.id == right.id
            && left.service_id == right.service_id
            && left.service_name == right.service_name
            && left.service_epoch == right.service_epoch
            && left.node_id == right.node_id
            && left.node_name == right.node_name
            && left.counts == right.counts
            && left.detail == right.detail
    }

    /// Drops compact progress rows older than the retained generation window.
    ///
    /// This keeps one reporting node from keeping a durable row for every historical service
    /// generation. The current and recent generations remain available for readiness, rollout, and
    /// stop workflows that may still be catching up during replacement.
    fn prune_stale_service_progress_records(
        tracker: &mut super::ServiceProgressTracker,
        latest_key: (Uuid, Uuid),
        latest_epoch: u64,
    ) -> Vec<Uuid> {
        let stale_progress_ids = tracker
            .records
            .iter()
            .filter_map(|(progress_id, record)| {
                let same_service_node =
                    record.service_id == latest_key.0 && record.node_id == latest_key.1;
                let stale_generation = record
                    .service_epoch
                    .saturating_add(super::SERVICE_PROGRESS_RETAIN_GENERATIONS)
                    < latest_epoch;
                (same_service_node && stale_generation).then_some(*progress_id)
            })
            .collect::<Vec<_>>();

        if stale_progress_ids.is_empty() {
            return stale_progress_ids;
        }

        let stale_lookup = stale_progress_ids.iter().copied().collect::<HashSet<_>>();
        for progress_id in &stale_progress_ids {
            tracker.records.remove(progress_id);
        }
        tracker
            .tasks
            .retain(|_, entry| !stale_lookup.contains(&entry.progress_id));

        stale_progress_ids
    }

    /// Returns true when an inbound compact progress row is outside the retained generation window.
    ///
    /// Local progress cleanup tombstones old generation rows, but stale gossip can
    /// arrive after that tombstone is written. This guard uses the service
    /// registry and the in-memory progress high watermark to reject old inbound
    /// rows before they can recreate compact progress that this node already
    /// knows is obsolete.
    pub(super) async fn should_ignore_stale_service_progress(
        &self,
        record: &ServiceGenerationProgressRecord,
    ) -> bool {
        let mut latest_epoch = record.service_epoch;
        match self.core.service_registry.get(record.service_id) {
            Ok(Some(service)) => {
                latest_epoch = latest_epoch.max(service.service_epoch);
            }
            Ok(None) => {}
            Err(err) => {
                warn!(
                    target: "task",
                    service = %record.service_id,
                    progress = %record.id,
                    "failed to load service while checking compact progress retention: {err:#}"
                );
            }
        }

        let latest_key = (record.service_id, record.node_id);
        if let Some(tracked_epoch) = self
            .local_state
            .service_progress
            .lock()
            .await
            .latest_epochs
            .get(&latest_key)
            .copied()
        {
            latest_epoch = latest_epoch.max(tracked_epoch);
        }

        let stale = record
            .service_epoch
            .saturating_add(super::SERVICE_PROGRESS_RETAIN_GENERATIONS)
            < latest_epoch;
        if stale {
            debug!(
                target: "task",
                progress = %record.id,
                service = %record.service_name,
                epoch = record.service_epoch,
                latest_epoch,
                node = %record.node_id,
                "ignoring stale compact service progress outside retained generation window"
            );
        }
        stale
    }

    /// Records the newest accepted compact progress generation for one service/node pair.
    ///
    /// Inbound progress may be observed before this node publishes any local
    /// progress for that service. Recording accepted epochs lets later stale
    /// progress from the same reporting node be rejected without scanning the
    /// workload store.
    pub(super) async fn remember_service_progress_epoch(
        &self,
        record: &ServiceGenerationProgressRecord,
    ) {
        let latest_key = (record.service_id, record.node_id);
        let mut tracker = self.local_state.service_progress.lock().await;
        let entry = tracker
            .latest_epochs
            .entry(latest_key)
            .or_insert(record.service_epoch);
        *entry = (*entry).max(record.service_epoch);
    }

    /// Adjusts one lifecycle counter in a compact service progress aggregate.
    fn adjust_service_progress_count(
        record: &mut ServiceGenerationProgressRecord,
        state: &WorkloadPhase,
        increment: bool,
    ) {
        Self::adjust_service_progress_counter(&mut record.counts.observed, increment);
        let counter = match state {
            WorkloadPhase::Pending | WorkloadPhase::Pulling | WorkloadPhase::Creating => {
                &mut record.counts.starting
            }
            WorkloadPhase::VolumeUnavailable | WorkloadPhase::Paused => &mut record.counts.blocked,
            WorkloadPhase::Running => &mut record.counts.running,
            WorkloadPhase::Stopping => &mut record.counts.stopping,
            WorkloadPhase::Stopped
            | WorkloadPhase::Failed
            | WorkloadPhase::Exited(_)
            | WorkloadPhase::Unknown => &mut record.counts.terminal,
        };
        Self::adjust_service_progress_counter(counter, increment);
    }

    /// Adjusts one service progress count in the requested direction.
    fn adjust_service_progress_counter(counter: &mut u64, increment: bool) {
        if increment {
            *counter = counter.saturating_add(1);
        } else {
            *counter = counter.saturating_sub(1);
        }
    }

    /// Clears stale diagnostic detail once the aggregate has no blocked or terminal states.
    fn clear_service_progress_detail_if_healthy(record: &mut ServiceGenerationProgressRecord) {
        if record.counts.blocked == 0 && record.terminal_total() == 0 {
            record.detail = None;
        }
    }

    /// Records an outbound workload gossip event after caller-side suppression decisions.
    async fn buffer_gossip_event_unsuppressed(
        &self,
        event: WorkloadEvent,
        view: Option<ClusterViewId>,
    ) {
        let labels = workload_gossip_metric_labels(&event);
        let propagation = event.propagation_class();
        crate::observability::metrics::record_workload_gossip_event(
            labels.event,
            labels.representation,
            labels.owner,
            labels.phase,
            propagation.as_str(),
        );

        let view = view.unwrap_or_else(|| self.core.registry.cluster_view().active_view());
        let task_in_view = (workload_event_id(&event), view);
        let mut dirty = self.local_state.dirty_gossip_workloads.lock().await;
        match dirty.get_mut(&task_in_view) {
            Some(current) => current.merge(event),
            None => {
                dirty.insert(task_in_view, super::DirtyWorkloadGossipRecord::new(event));
            }
        }
        drop(dirty);
        self.local_state.dirty_gossip_notify.notify_one();
    }

    /// Records the latest workload event for gossip. A view-scoped write supplies its saved view
    /// so a split during cleanup cannot label the event as coming from the new view.
    pub(super) async fn buffer_gossip_event(
        &self,
        event: WorkloadEvent,
        view: Option<ClusterViewId>,
    ) {
        let labels = workload_gossip_metric_labels(&event);
        let propagation = event.propagation_class();
        if should_suppress_routine_service_gossip(&event) {
            crate::observability::metrics::record_workload_gossip_suppressed(
                labels.event,
                labels.representation,
                labels.owner,
                labels.phase,
                propagation.as_str(),
                "routine_service_lifecycle",
            );
            if let Err(err) = self.publish_service_progress_for_event(&event).await {
                warn!(
                    target: "task",
                    "failed to publish compact service progress for suppressed workload update: {err:#}"
                );
            }
            return;
        }

        if let Some(progress_event) = service_progress_event_ref(&event)
            && should_publish_service_progress_for_phase(progress_event.state)
            && let Err(err) = self.publish_service_progress_for_event(&event).await
        {
            warn!(
                target: "task",
                "failed to publish compact service progress for workload update: {err:#}"
            );
        }

        self.buffer_gossip_event_unsuppressed(event, view).await;
    }

    /// Returns sparse detail for blocked or terminal state aggregates.
    fn service_progress_detail_for_state(
        state: &WorkloadPhase,
        reason: Option<&String>,
    ) -> Option<String> {
        if matches!(
            state,
            WorkloadPhase::VolumeUnavailable
                | WorkloadPhase::Stopped
                | WorkloadPhase::Failed
                | WorkloadPhase::Exited(_)
                | WorkloadPhase::Unknown
        ) && let Some(reason) = reason
            && !reason.is_empty()
        {
            return Some(reason.clone());
        }

        None
    }

    /// Drains the current dirty gossip buffer into the shared outbound gossip queue.
    ///
    /// Each logical update survives a small bounded number of fanout rounds so one transition can
    /// cover more than one peer sample without turning back into an unbounded relay flood.
    pub(super) async fn flush_dirty_gossip_events(&self) -> Result<bool, anyhow::Error> {
        let pending = {
            let mut dirty = self.local_state.dirty_gossip_workloads.lock().await;
            std::mem::take(&mut *dirty)
        };
        if pending.is_empty() {
            return Ok(false);
        }

        let pending_count = pending.len();
        let mut emitted_count = 0usize;
        let mut retained_count = 0usize;
        let mut retained = HashMap::new();
        let active_view = self.core.registry.cluster_view().active_view();
        for (task_in_view, mut record) in pending {
            let (_, queued_view) = task_in_view;
            let queued_in_active_view = queued_view == active_view;

            // Old updates can recreate rows pruned by a split. Removals still reach all views.
            for event in record.events() {
                let is_removal = matches!(event, WorkloadEvent::Remove { .. });
                if !is_removal && !queued_in_active_view {
                    continue;
                }

                let message = Message::Workload {
                    id: Uuid::new_v4(),
                    event,
                    view: if is_removal { None } else { Some(queued_view) },
                };
                self.tx()
                    .send(message)
                    .await
                    .map_err(|e| anyhow::anyhow!("failed to flush workload gossip: {e}"))?;
                emitted_count += 1;
            }

            let latest_is_removal = matches!(record.latest, WorkloadEvent::Remove { .. });
            if !queued_in_active_view && !latest_is_removal {
                continue;
            }

            if record.retain_after_flush() {
                retained_count += 1;
                retained.insert(task_in_view, record);
            }
        }

        crate::observability::metrics::record_workload_gossip_flush(
            pending_count,
            emitted_count,
            retained_count,
        );

        let mut dirty = self.local_state.dirty_gossip_workloads.lock().await;
        for (task_in_view, record) in retained {
            dirty.entry(task_in_view).or_insert(record);
        }

        Ok(!dirty.is_empty())
    }

    /// Reclaim local slots and GPUs after their workload and runtime owners are gone.
    pub(super) async fn cleanup_orphaned_slots(&self) {
        const MAX_ATTEMPTS: usize = 5;

        for _ in 0..MAX_ATTEMPTS {
            let snapshot = match self.core.scheduler.snapshot().await {
                Ok(Some(snapshot)) => snapshot,
                Ok(None) => return,
                Err(error) => {
                    warn!(target: "task", %error, "orphaned slot cleanup waits for readable scheduler reservations");
                    return;
                }
            };

            let reserved: Vec<SlotId> = snapshot
                .slots
                .iter()
                .filter_map(|slot| match &slot.state {
                    SlotState::Reserved(reservation) if reservation.owner == self.local_node_id => {
                        Some(slot.slot_id)
                    }
                    _ => None,
                })
                .collect();

            let reserved_gpus: Vec<String> = snapshot
                .gpu_devices
                .iter()
                .filter_map(|device| match &device.state {
                    GpuDeviceState::Reserved(reservation)
                        if reservation.owner == self.local_node_id =>
                    {
                        Some(device.device_id.clone())
                    }
                    _ => None,
                })
                .collect();

            if reserved.is_empty() && reserved_gpus.is_empty() {
                return;
            }

            let active = match self.collect_local_slot_ids().await {
                Ok(ids) => ids,
                Err(err) => {
                    warn!(
                        target: "task",
                        "failed to collect active slots while cleaning orphans: {err}"
                    );
                    return;
                }
            };

            let active_gpus = match self.collect_local_gpu_device_ids().await {
                Ok(ids) => ids,
                Err(err) => {
                    warn!(
                        target: "task",
                        "failed to collect active gpu devices while cleaning orphans: {err}"
                    );
                    return;
                }
            };

            let to_free: Vec<SlotId> = reserved
                .into_iter()
                .filter(|slot_id| !active.contains(slot_id))
                .collect();

            let gpu_to_free: Vec<String> = reserved_gpus
                .into_iter()
                .filter(|device_id| !active_gpus.contains(device_id))
                .collect();

            if to_free.is_empty() && gpu_to_free.is_empty() {
                return;
            }

            match self
                .core
                .scheduler
                .reclaim_resources(snapshot.version, &to_free, &gpu_to_free)
                .await
            {
                Ok(_) => return,
                Err(SchedulerError::SnapshotMismatch { .. })
                | Err(SchedulerError::SlotsNotReserved { .. })
                | Err(SchedulerError::GpuDevicesNotReserved { .. }) => continue,
                Err(err) => {
                    warn!(
                        target: "task",
                        "failed to free orphaned resources slots={:?} gpus={:?}: {err}",
                        to_free,
                        gpu_to_free
                    );
                    return;
                }
            }
        }
    }

    /// Collects the set of slot IDs that belong to tasks owned by this node.
    pub(super) async fn collect_local_slot_ids(&self) -> Result<HashSet<SlotId>, anyhow::Error> {
        let task_index = self.load_workload_value_index().await?;
        let mut slots = HashSet::new();
        slots.extend(self.runtime.runtime_set.owned_slots()?.keys().copied());
        for value in task_index.values() {
            if value.node_id == self.local_node_id {
                if value.slot_ids.is_empty() {
                    if let Some(slot_id) = value.slot_id {
                        slots.insert(slot_id);
                    }
                } else {
                    for slot_id in &value.slot_ids {
                        slots.insert(*slot_id);
                    }
                }
            }
        }

        Ok(slots)
    }

    /// Keep devices reserved for active tasks and surviving VMs. Terminal
    /// task records can outlive cleanup and still list their former GPUs.
    pub(super) async fn collect_local_gpu_device_ids(
        &self,
    ) -> Result<HashSet<String>, anyhow::Error> {
        let task_index = self.load_workload_value_index().await?;
        let mut device_ids: HashSet<_> =
            self.runtime.runtime_set.owned_gpus()?.into_keys().collect();

        for value in task_index.values() {
            if value.node_id == self.local_node_id && task_requires_slots(&value.state) {
                device_ids.extend(value.gpu_device_ids.iter().cloned());
            }
        }

        Ok(device_ids)
    }

    /// Pushes a gossip event into the dispatcher queue.
    pub(super) async fn enqueue_gossip(&self, event: WorkloadEvent) -> Result<(), anyhow::Error> {
        self.buffer_gossip_event(event, None).await;
        Ok(())
    }

    /// Records one workload gossip event without waiting on the shared outbound queue.
    pub(super) async fn enqueue_gossip_best_effort(
        &self,
        event: WorkloadEvent,
    ) -> Result<(), anyhow::Error> {
        self.buffer_gossip_event(event, None).await;
        Ok(())
    }

    /// Stops one runtime instance with a bounded wall-clock timeout so retries are possible.
    async fn stop_instance_bounded(
        &self,
        instance_identifier: &RuntimeInstanceRef,
        timeout_budget: Duration,
    ) -> Result<(), anyhow::Error> {
        let timeout_budget = timeout_budget.max(Duration::from_millis(1));
        match timeout(
            timeout_budget,
            self.runtime
                .runtime_set
                .stop_instance(instance_identifier, Some(timeout_budget)),
        )
        .await
        {
            Ok(Ok(())) | Ok(Err(RuntimeError::NotFound(_))) => Ok(()),
            Ok(Err(err)) => Err(anyhow::anyhow!("runtime stop failed: {err}")),
            Err(_) => Err(anyhow::anyhow!(
                "runtime stop timed out after {:?}",
                timeout_budget
            )),
        }
    }

    /// Removes one runtime instance with a bounded wall-clock timeout so stale stops can retry.
    pub(super) async fn remove_instance_bounded(
        &self,
        instance_identifier: &RuntimeInstanceRef,
        force: bool,
        remove_volumes: bool,
        timeout_budget: Duration,
    ) -> Result<(), anyhow::Error> {
        let timeout_budget = timeout_budget.max(Duration::from_millis(1));
        match timeout(
            timeout_budget,
            self.runtime
                .runtime_set
                .remove_instance(instance_identifier, force, remove_volumes),
        )
        .await
        {
            Ok(Ok(())) | Ok(Err(RuntimeError::NotFound(_))) => Ok(()),
            Ok(Err(err)) if instance_remove_in_progress(&err) => Ok(()),
            Ok(Err(err)) => Err(anyhow::anyhow!("runtime remove failed: {err}")),
            Err(_) => Err(anyhow::anyhow!(
                "runtime remove timed out after {:?}",
                timeout_budget
            )),
        }
    }

    /// Performs a graceful stop of a locally owned task and tears down its runtime instance.
    pub(super) async fn perform_local_stop(
        &self,
        spec: WorkloadSpec,
    ) -> Result<WorkloadSpec, anyhow::Error> {
        if matches!(spec.state, WorkloadPhase::Stopped) {
            return Ok(spec);
        }

        let id = spec.id;
        let Some(_stop_guard) = self.try_begin_stop(id).await else {
            debug!(
                target: "task",
                task = %id,
                "stop workflow already in progress; deferring duplicate stop attempt"
            );
            return Err(anyhow!(
                "stop workflow for task {id} is already in progress"
            ));
        };

        let mut updated = spec.clone();
        if !matches!(spec.state, WorkloadPhase::Stopping) {
            updated.phase_version = updated.phase_version.saturating_add(1);
            updated.state = WorkloadPhase::Stopping;
            updated.phase_reason = None;
            updated.phase_progress = None;
            updated.updated_at = Utc::now().to_rfc3339();
            self.persist_spec(&updated).await?;
            self.enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(updated.clone())))
                .await?;
        }

        self.stop_local_task_resources(&spec, false).await?;

        if !matches!(updated.state, WorkloadPhase::Stopped) {
            updated.phase_version = updated.phase_version.saturating_add(1);
        }
        updated.state = WorkloadPhase::Stopped;
        updated.phase_reason = None;
        updated.phase_progress = None;
        updated.updated_at = Utc::now().to_rfc3339();
        if spec.agent_vm().is_some() {
            self.release_session_slots(&spec).await?;
            updated.slot_ids.clear();
            updated.slot_id = None;
        } else if !spec.slot_ids.is_empty() {
            for slot_id in &spec.slot_ids {
                self.release_slot(*slot_id)
                    .await
                    .with_context(|| "scheduler release failed during stop".to_string())?;
            }
            updated.slot_ids.clear();
            updated.slot_id = None;
            updated.cpu_millis = 0;
            updated.memory_bytes = 0;
        }

        self.persist_spec(&updated).await?;
        self.enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(updated.clone())))
            .await?;
        self.cleanup_orphaned_slots().await;
        self.remove_spec_through_epoch(id, updated.task_epoch)
            .await?;
        self.enqueue_gossip(WorkloadEvent::Remove {
            id,
            task_epoch: updated.task_epoch,
        })
        .await?;
        if let Err(err) = self.cleanup_orphaned_local_attachments().await {
            warn!(
                target: "task",
                task = %id,
                "failed to run orphaned attachment cleanup after stop: {err}"
            );
        }
        Ok(updated)
    }

    /// Quiesces one task's local resources for daemon shutdown without changing durable demand.
    ///
    /// A daemon restart is not a workload stop. The persisted phase and scheduler reservations
    /// remain intact so ordinary startup reconciliation can recreate the runtime. Failed cleanup
    /// also remains retryable because the same task row selects this method on the next pass.
    pub(super) async fn quiesce_local_task_for_daemon_shutdown(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<(), anyhow::Error> {
        let id = spec.id;
        let Some(_stop_guard) = self.try_begin_stop(id).await else {
            debug!(
                target: "task",
                task = %id,
                "stop workflow already in progress; deferring daemon quiescence"
            );
            return Err(anyhow!(
                "stop workflow for task {id} is already in progress"
            ));
        };

        let preserve_retry = spec.execution_platform == ExecutionPlatform::MicroVm
            && spec.state == WorkloadPhase::Pending
            && self
                .restart_for_launch(spec.id, spec.task_epoch, spec.launch_attempt)?
                .is_some();

        self.stop_local_task_resources(spec, preserve_retry).await
    }

    /// Stops and removes one task's local runtime-owned resources without editing its task row.
    async fn stop_local_task_resources(
        &self,
        spec: &WorkloadSpec,
        preserve_retry: bool,
    ) -> Result<(), anyhow::Error> {
        let id = spec.id;

        // Resolve sandbox identity before forgetting the cached handle. A failed
        // inspection must leave the reservation available for a cleanup retry.
        let sandbox = if spec.sandbox_expiry().is_some() {
            self.inspect_runtime_for_task(spec)
                .await?
                .filter(|instance| super::launch::matches_sandbox_launch(spec, &instance.info))
                .map(|instance| instance.runtime)
        } else {
            None
        };

        let identifier_entry = self.local_state.local_instances.lock().await.remove(&id);
        self.local_state.liveness_probes.lock().await.remove(&id);

        let instance_identifier = match identifier_entry {
            _ if spec.sandbox_expiry().is_some() => sandbox,
            Some(instance_identifier) => Some(instance_identifier),
            None => {
                let instance_name = format!("mantissa-{id}");
                match self
                    .resolve_existing_runtime_instance(&instance_name, &runtime_requirements(spec))
                    .await
                {
                    Ok(runtime) => runtime,
                    Err(err) if spec.agent_vm().is_some() => return Err(err.into()),
                    Err(err) => {
                        warn!(
                            target: "task",
                            task = %id,
                            instance = %instance_name,
                            "failed to resolve runtime instance before stop: {err}"
                        );
                        None
                    }
                }
            }
        };

        if let Err(err) = self.set_task_traffic_published(id, false).await {
            warn!(
                target: "task",
                task = %id,
                "failed to withdraw task traffic before stop: {err:#}"
            );
        }

        // Pre-stop hooks and the runtime stop call share one shutdown budget so the task never
        // exceeds its configured graceful termination window.
        let stop_deadline =
            Instant::now() + self.effective_task_stop_timeout(spec.termination_grace_period_secs);
        if let Some(instance_identifier) = instance_identifier.as_ref() {
            if !preserve_retry {
                self.run_pre_stop_hook(spec, instance_identifier, stop_deadline)
                    .await;
            }

            match self
                .stop_instance_bounded(instance_identifier, remaining_stop_timeout(stop_deadline))
                .await
            {
                Ok(()) => {}
                Err(err) => {
                    // The caller retains its durable task row, so the next stop or shutdown pass
                    // resolves the same named runtime and retries after this bounded timeout.
                    return Err(err);
                }
            }

            let remaining = remaining_stop_timeout(stop_deadline);
            if preserve_retry {
                timeout(
                    remaining,
                    self.runtime
                        .runtime_set
                        .release_stopped_boot(instance_identifier),
                )
                .await
                .context("release stopped microVM before storage shutdown")??;
            } else {
                self.remove_instance_bounded(instance_identifier, false, true, remaining)
                    .await
                    .with_context(|| {
                        format!(
                            "remove instance {} while stopping task {id}",
                            instance_identifier.handle
                        )
                    })?;
            }
        }

        self.cleanup_secret_artifacts(id).await;
        self.unpublish_task_volume_mounts(spec)
            .await
            .with_context(|| format!("failed to unpublish local volume mounts for task {id}"))?;

        // This path is already stopping a locally owned task. Force registry cleanup so a
        // concurrent task-spec removal cannot make attachment teardown leave stale demand rows.
        if let Err(err) = self
            .teardown_runtime_attachments(id, HashSet::new(), true)
            .await
        {
            if spec.agent_vm().is_some() {
                return Err(err);
            }

            warn!(
                target: "task",
                "failed to teardown network attachments for task {}: {err}",
                id
            );
        }
        Ok(())
    }

    /// Executes the task pre-stop hook inside the running runtime instance before termination begins.
    ///
    /// The hook is best-effort. Any failure is logged and the stop workflow continues because
    /// drain and rollout correctness must not depend on user-provided shutdown commands.
    async fn run_pre_stop_hook(
        &self,
        spec: &WorkloadSpec,
        instance_identifier: &RuntimeInstanceRef,
        stop_deadline: Instant,
    ) {
        let Some(command) = spec.pre_stop_command.as_deref() else {
            return;
        };
        if !self
            .runtime
            .runtime_set
            .capabilities_for_runtime(instance_identifier)
            .map(|capabilities| capabilities.exec)
            .unwrap_or(false)
        {
            warn!(
                target: "task",
                task = %spec.id,
                "skipping pre-stop hook because the runtime backend does not support exec"
            );
            return;
        }

        let remaining = remaining_stop_timeout(stop_deadline);
        if remaining.is_zero() {
            warn!(
                target: "task",
                task = %spec.id,
                "skipping pre-stop hook because the graceful shutdown budget is exhausted"
            );
            return;
        }

        match self
            .runtime
            .runtime_set
            .exec_instance(instance_identifier, command, Some(remaining))
            .await
        {
            Ok(result) => {
                if let Some(exit_code) = result.exit_code
                    && exit_code != 0
                {
                    warn!(
                        target: "task",
                        task = %spec.id,
                        exit_code,
                        "pre-stop hook exited with a non-zero status"
                    );
                }
            }
            Err(RuntimeError::NotFound(_)) => {
                debug!(
                    target: "task",
                    task = %spec.id,
                    "skipping pre-stop hook because the runtime instance is already absent"
                );
            }
            Err(RuntimeError::Timeout) => {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "pre-stop hook timed out before graceful termination completed"
                );
            }
            Err(err) => {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "pre-stop hook failed: {err}"
                );
            }
        }
    }

    /// Resolves the effective stop timeout for a local runtime operation.
    ///
    /// During maintenance drain, the node-level override replaces the task's own
    /// termination grace period so evacuation does not inherit an arbitrarily long
    /// application default.
    fn effective_task_stop_timeout(&self, task_grace_period_secs: Option<u32>) -> Duration {
        if let Some(override_secs) = self
            .core
            .registry
            .peer_scheduling(self.local_node_id)
            .filter(|state| state.drain_requested)
            .and_then(|state| state.drain_task_stop_timeout_secs)
        {
            return Duration::from_secs(u64::from(override_secs));
        }

        task_stop_timeout(task_grace_period_secs)
    }

    /// Frees a failed task's resources and keeps safe startup diagnostics for task inspection.
    pub(super) async fn mark_task_failed(
        &self,
        mut spec: WorkloadSpec,
        error: anyhow::Error,
    ) -> anyhow::Error {
        if spec.sandbox_expiry().is_some() {
            // Keep the reservation until normal stop has removed the private disk.
            // A delayed startup error cannot reverse a concurrent stop request.
            let Ok(Some(mut current)) = self.try_load_spec(spec.id).await else {
                return error;
            };
            if matches!(
                current.state,
                WorkloadPhase::Stopping | WorkloadPhase::Stopped
            ) {
                return error;
            }

            if current.owner != spec.owner
                || current.node_id != self.local_node_id
                || current.task_epoch != spec.task_epoch
            {
                return error;
            }

            current.state = WorkloadPhase::Failed;
            current.phase_version = current.phase_version.saturating_add(1);
            current.phase_reason = Some(format!("{error:#}"));
            current.phase_progress = None;
            current.updated_at = Utc::now().to_rfc3339();
            if let Err(update) = self.persist_spec(&current).await {
                return update.context(error);
            }
            if let Err(update) = self
                .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(current)))
                .await
            {
                return update.context(error);
            }

            return error;
        }

        if spec.agent_vm().is_some() {
            let result = RuntimeTerminal::Failed(format!("{error:#}"));
            if let Err(cleanup) = self.finish_session_vm(&spec, result).await {
                return cleanup.context(error);
            }
            return error;
        }

        let task_id = spec.id;
        warn!(
            target: "task",
            error = %error,
            error_chain = %format!("{error:#}"),
            task = %spec.name,
            task_id = %task_id,
            "marking task as failed"
        );

        {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.remove(&task_id);
        }

        self.cleanup_secret_artifacts(task_id).await;
        if let Err(err) = self.unpublish_task_volume_mounts(&spec).await {
            warn!(
                target: "task",
                task = %task_id,
                "failed to unpublish local volume mounts after failure: {err:#}"
            );
        }

        if let Err(err) = self
            .teardown_runtime_attachments(task_id, HashSet::new(), true)
            .await
        {
            warn!(
                target: "task",
                "failed to teardown attachments after failure of {}: {err}",
                task_id
            );
        }

        if !spec.slot_ids.is_empty() {
            for slot_id in &spec.slot_ids {
                if let Err(err) = self.release_slot(*slot_id).await {
                    warn!(
                        target: "task",
                        "failed to release slot {} after failure of {}: {err}",
                        slot_id,
                        task_id
                    );
                }
            }
            spec.slot_ids.clear();
            spec.slot_id = None;
        }

        // Ensure the failed transition is causally newer than any concurrent local write.
        if let Ok(current) = self.load_spec(task_id).await {
            if matches!(current.state, WorkloadPhase::Failed)
                && current.last_terminal_observed_launch == Some(current.launch_attempt)
                && current.launch_attempt >= spec.launch_attempt
            {
                return error;
            }
            if current.phase_version > spec.phase_version {
                spec.phase_version = current.phase_version;
            }
            if current.launch_attempt > spec.launch_attempt {
                spec.launch_attempt = current.launch_attempt;
            }
            if spec.last_terminal_observed_launch.is_none() {
                spec.last_terminal_observed_launch = current.last_terminal_observed_launch;
            }
        }
        spec.phase_version = spec.phase_version.saturating_add(1);
        spec.state = WorkloadPhase::Failed;
        spec.last_terminal_observed_launch = Some(spec.launch_attempt);
        spec.phase_reason = error
            .downcast_ref::<RuntimeError>()
            .filter(|error| {
                matches!(
                    error,
                    RuntimeError::StartupTimeout(_) | RuntimeError::StartupFailed(_)
                )
            })
            .map(ToString::to_string);
        spec.phase_progress = None;
        spec.updated_at = Utc::now().to_rfc3339();

        if let Err(err) = self.persist_spec(&spec).await {
            warn!(
                target: "task",
                "failed to persist failed state for task {}: {err}",
                task_id
            );
        } else if let Err(err) = self
            .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
            .await
        {
            warn!(
                target: "task",
                "failed to broadcast failed state for task {}: {err}",
                task_id
            );
        }

        self.cleanup_orphaned_slots().await;
        error
    }

    /// Marks a task as exited with one terminal process exit code and frees any owned resources.
    pub(super) async fn mark_task_exited(
        &self,
        mut spec: WorkloadSpec,
        exit_code: i32,
        detail: Option<String>,
    ) {
        let task_id = spec.id;
        let mut reason = format!("marking task as exited with status code {exit_code}");
        if let Some(detail) = detail.as_deref() {
            reason.push_str(": ");
            reason.push_str(detail);
        }
        warn!(
            target: "task",
            task = %spec.name,
            task_id = %task_id,
            exit_code,
            "{reason}"
        );

        {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.remove(&task_id);
        }

        self.cleanup_secret_artifacts(task_id).await;
        if let Err(err) = self.unpublish_task_volume_mounts(&spec).await {
            warn!(
                target: "task",
                task = %task_id,
                "failed to unpublish local volume mounts after exit: {err:#}"
            );
        }

        if let Err(err) = self
            .teardown_runtime_attachments(task_id, HashSet::new(), true)
            .await
        {
            warn!(
                target: "task",
                "failed to teardown attachments after exit of {}: {err}",
                task_id
            );
        }

        if !spec.slot_ids.is_empty() {
            for slot_id in &spec.slot_ids {
                if let Err(err) = self.release_slot(*slot_id).await {
                    warn!(
                        target: "task",
                        "failed to release slot {} after exit of {}: {err}",
                        slot_id,
                        task_id
                    );
                }
            }
            spec.slot_ids.clear();
            spec.slot_id = None;
        }

        if let Ok(current) = self.load_spec(task_id).await {
            if matches!(current.state, WorkloadPhase::Exited(current_code) if current_code == exit_code)
                && current.last_terminal_observed_launch == Some(current.launch_attempt)
                && current.launch_attempt >= spec.launch_attempt
            {
                return;
            }
            if current.phase_version > spec.phase_version {
                spec.phase_version = current.phase_version;
            }
            if current.launch_attempt > spec.launch_attempt {
                spec.launch_attempt = current.launch_attempt;
            }
            if spec.last_terminal_observed_launch.is_none() {
                spec.last_terminal_observed_launch = current.last_terminal_observed_launch;
            }
        }
        spec.phase_version = spec.phase_version.saturating_add(1);
        spec.state = WorkloadPhase::Exited(exit_code);
        spec.last_terminal_observed_launch = Some(spec.launch_attempt);
        spec.phase_reason = detail.and_then(|detail| {
            let trimmed = detail.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        });
        spec.phase_progress = None;
        spec.updated_at = Utc::now().to_rfc3339();

        if let Err(err) = self.persist_spec(&spec).await {
            warn!(
                target: "task",
                "failed to persist exited state for task {}: {err}",
                task_id
            );
        } else if let Err(err) = self
            .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
            .await
        {
            warn!(
                target: "task",
                "failed to broadcast exited state for task {}: {err}",
                task_id
            );
        }

        self.cleanup_orphaned_slots().await;
    }

    /// Marks a task as blocked on local volume availability while preserving its reservations.
    pub(super) async fn mark_task_volume_unavailable(
        &self,
        mut spec: WorkloadSpec,
        error: anyhow::Error,
    ) -> anyhow::Error {
        // Creating is durable before Firecracker receives the prompt. After
        // that point a retry could execute the same input a second time.
        if spec.agent_vm().is_some()
            && matches!(spec.state, WorkloadPhase::Creating | WorkloadPhase::Running)
        {
            return self.mark_task_failed(spec, error).await;
        }

        let task_id = spec.id;
        let reason = error.to_string();
        warn!(
            target: "task",
            error = %error,
            error_chain = %format!("{error:#}"),
            task = %spec.name,
            task_id = %task_id,
            "marking task as volume unavailable"
        );

        let instance_id = {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.remove(&task_id)
        };
        if let Some(instance_id) = instance_id {
            // The storage path is already unsafe or unavailable here. A graceful stop can leave
            // the runtime restart policy active until its timeout expires, allowing an entrypoint
            // to restart against the bare directory below a detached mount. Force removal stops
            // that restart loop before local volume cleanup proceeds.
            if let Err(remove_err) = self
                .remove_instance_bounded(&instance_id, true, true, Duration::from_secs(10))
                .await
            {
                warn!(
                    target: "task",
                    instance = %instance_id.handle,
                    "failed to remove runtime instance after volume loss: {remove_err}"
                );
            }
        }

        self.cleanup_secret_artifacts(task_id).await;
        if let Err(err) = self.unpublish_task_volume_mounts(&spec).await {
            warn!(
                target: "task",
                task = %task_id,
                "failed to unpublish local volume mounts after volume block: {err:#}"
            );
        }

        if let Err(err) = self
            .teardown_runtime_attachments(task_id, HashSet::new(), true)
            .await
        {
            warn!(
                target: "task",
                "failed to teardown attachments after volume block of {}: {err}",
                task_id
            );
        }

        if let Ok(current) = self.load_spec(task_id).await {
            // This failure belongs to the launch and owner carried by `spec`. A stop request,
            // task replacement, or later launch that became durable while cleanup was running
            // must win permanently. Otherwise this stale failure can turn `Stopping` back into
            // `VolumeUnavailable` and delay removal until a later service safety sweep.
            if current.task_epoch != spec.task_epoch
                || current.node_id != spec.node_id
                || current.launch_attempt > spec.launch_attempt
                || matches!(
                    current.state,
                    WorkloadPhase::Stopping
                        | WorkloadPhase::Stopped
                        | WorkloadPhase::Failed
                        | WorkloadPhase::Exited(_)
                )
            {
                return error;
            }
            if matches!(current.state, WorkloadPhase::VolumeUnavailable)
                && current.phase_reason.as_deref() == Some(reason.as_str())
            {
                return error;
            }
            if current.phase_version > spec.phase_version {
                spec = current;
            }
        }

        spec.phase_version = spec.phase_version.saturating_add(1);
        spec.state = WorkloadPhase::VolumeUnavailable;
        spec.phase_reason = Some(reason);
        spec.phase_progress = None;
        spec.updated_at = Utc::now().to_rfc3339();

        if let Err(err) = self.persist_spec(&spec).await {
            warn!(
                target: "task",
                "failed to persist volume-unavailable state for task {}: {err}",
                task_id
            );
        } else if let Err(err) = self
            .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
            .await
        {
            warn!(
                target: "task",
                "failed to broadcast volume-unavailable state for task {}: {err}",
                task_id
            );
        }

        self.cleanup_orphaned_slots().await;
        error
    }

    /// Lists local running service metadata without contacting the runtime before policy selection.
    ///
    /// Autoscale sampling only needs the local service slice, so this walks the cached workload
    /// index and skips non-service, remote and non-running rows. Runtime liveness is checked
    /// only when an eligible replica is sampled.
    pub(crate) async fn list_local_running_service_replicas(
        &self,
    ) -> anyhow::Result<Vec<LocalServiceReplica>> {
        let values = self.load_workload_value_index().await?;
        let mut replicas = Vec::new();

        for value in values.values() {
            if value.node_id != self.local_node_id || value.state != WorkloadPhase::Running {
                continue;
            }
            let Some(owner) = value.service_owner() else {
                continue;
            };
            replicas.push(LocalServiceReplica {
                service_id: compute_service_id(&owner.service_name),
                service_name: owner.service_name.clone(),
                template_name: owner.template.clone(),
                task_id: value.id,
                cpu_requested_millis: value.cpu_millis,
                memory_requested_bytes: value.memory_bytes,
            });
        }

        Ok(replicas)
    }

    /// Samples runtime usage for the provided local service replicas.
    ///
    /// Runtime usage is soft telemetry. Missing instances and unsupported backend sampling are
    /// logged at debug level and skipped so autoscale control input never blocks reconciliation.
    pub(crate) async fn sample_local_service_replicas_usage(
        &self,
        replicas: Vec<LocalServiceReplica>,
    ) -> anyhow::Result<Vec<LocalServiceRuntimeUsageSample>> {
        let values = self.load_workload_value_index().await?;
        let mut samples = Vec::with_capacity(replicas.len());

        for replica in replicas {
            let Some(value) = values.get(&replica.task_id) else {
                continue;
            };
            if value.node_id != self.local_node_id || value.state != WorkloadPhase::Running {
                continue;
            }
            let spec = value_to_spec(value.id, value.clone());
            let Some(runtime) = self
                .resolve_live_or_named_runtime_for_task(&spec)
                .await
                .with_context(|| format!("failed to resolve runtime for task {}", value.id))?
            else {
                continue;
            };

            match self
                .runtime
                .runtime_set
                .sample_instance_usage(&runtime)
                .await
            {
                Ok(usage) => samples.push(LocalServiceRuntimeUsageSample {
                    replica,
                    runtime,
                    usage,
                }),
                Err(RuntimeError::NotFound(_)) => {}
                Err(err) => {
                    debug!(
                        target: "task",
                        task_id = %replica.task_id,
                        runtime_backend = %runtime.backend_kind,
                        runtime_handle = %runtime.handle,
                        "failed to sample runtime usage: {err}"
                    );
                }
            }
        }

        Ok(samples)
    }

    /// Resolves the live backend-qualified runtime reference for a task from cache and name.
    ///
    /// This keeps running-task reconciliation resilient when local in-memory tracking drifts
    /// or the runtime returns canonical ids that differ from Mantissa's deterministic names.
    pub(super) async fn resolve_live_instance_ref_for_task(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<Option<RuntimeInstanceRef>, RuntimeError> {
        let observation = self.inspect_runtime_for_task(spec).await?;

        Ok(observation.as_ref().and_then(live_runtime_ref))
    }

    /// Resolves a cached or named runtime reference for one task without requiring it to be live.
    async fn resolve_live_or_named_runtime_for_task(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<Option<RuntimeInstanceRef>, RuntimeError> {
        Ok(self
            .inspect_runtime_for_task(spec)
            .await?
            .map(|instance| instance.runtime))
    }

    /// Resolves and inspects one backend-qualified instance so reconciliation uses one observation.
    async fn inspect_runtime_for_task(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<Option<RuntimeDiscoveredInstance>, RuntimeError> {
        let candidate = {
            let guard = self.local_state.local_instances.lock().await;
            guard.get(&spec.id).cloned()
        };

        if let Some(candidate) = candidate {
            match self.runtime.runtime_set.inspect_instance(&candidate).await {
                Ok(info) => {
                    return Ok(Some(RuntimeDiscoveredInstance {
                        runtime: canonicalize_runtime_ref(&candidate, &info),
                        info,
                    }));
                }
                Err(RuntimeError::NotFound(_)) => {}
                Err(err) => return Err(err),
            }
        }

        let desired_name = format!("mantissa-{}", spec.id);

        self.runtime
            .runtime_set
            .inspect_named_instance(&desired_name, &runtime_requirements(spec))
            .await
    }

    /// Starts or reuses a runtime instance so the task transitions into running state locally.
    pub(super) async fn ensure_task_running(
        &self,
        spec: WorkloadSpec,
    ) -> Result<(), anyhow::Error> {
        // The read guard covers the complete reconcile attempt, including its final publications.
        // Shutdown closes admission before taking the write side, so no lifecycle update can race
        // after the daemon has started quiescing the runtime that update describes.
        let _launch_guard = self.local_state.local_launch_barrier.read().await;
        if self
            .local_state
            .shutdown_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }

        let Some(mut working) = self.try_load_spec(spec.id).await? else {
            return Ok(());
        };
        if working.node_id != self.local_node_id || !accepts_runtime_reconcile(&working.state) {
            return Ok(());
        }

        // The original launch owns the reconcile guard until it records readiness.
        // Recovering Creating means that launch ended without confirming the policy.
        if working.sandbox_expiry().is_some() && working.state == WorkloadPhase::Creating {
            return self.ensure_task_stopped(working).await;
        }

        if working.agent_vm().is_some()
            && matches!(
                working.state,
                WorkloadPhase::Creating | WorkloadPhase::Running
            )
        {
            return self.reconcile_session_vm(&mut working).await;
        }

        if working.state != WorkloadPhase::Running
            && self
                .restart_for_launch(working.id, working.task_epoch, working.launch_attempt)?
                .is_some_and(|retry| retry.ready_at_ms > super::unix_ms(Utc::now()))
        {
            return Ok(());
        }
        if let Err(err) = self.ensure_task_volumes_accessible(&working.volumes).await {
            let err = if is_volume_access_error(&err) {
                self.mark_task_volume_unavailable(working, err).await
            } else {
                self.mark_task_failed(working, err).await
            };
            return Err(err);
        }
        if self.reconcile_recorded_running_task(&mut working).await? {
            return Ok(());
        }

        if self.should_block_local_service_runtime(&working) {
            let reason = anyhow!(
                "service task launch suppressed while node {} is draining",
                self.local_node_id
            );
            let _ = self.mark_task_failed(working, reason).await;
            return Ok(());
        }

        // Guard launch with scheduler ownership so local start never proceeds without concrete
        // reservations for this task.
        working = self.ensure_task_lease_commit(&working).await?;
        self.ensure_task_reservations(&working).await?;

        let prepared_image = match self.pull_image_for_task(&working).await {
            Ok(image) => image,
            Err(error) => return Err(self.mark_task_failed(working, error).await),
        };

        // Drive a single state transition to `Creating` once image pull has completed.
        let Some(latest) = self.try_load_spec(working.id).await? else {
            return Ok(());
        };
        working = latest;
        if self.reconcile_recorded_running_task(&mut working).await? {
            return Ok(());
        }
        if !accepts_runtime_reconcile(&working.state) {
            return Ok(());
        }
        if working.node_id != self.local_node_id {
            return Ok(());
        }
        if self.should_block_local_service_runtime(&working) {
            let reason = anyhow!(
                "service task launch suppressed while node {} is draining",
                self.local_node_id
            );
            let _ = self.mark_task_failed(working, reason).await;
            return Ok(());
        }
        if let Err(err) = self.ensure_task_volumes_accessible(&working.volumes).await {
            let err = if is_volume_access_error(&err) {
                self.mark_task_volume_unavailable(working, err).await
            } else {
                self.mark_task_failed(working, err).await
            };
            return Err(err);
        }

        // Re-check after pull because phase updates and concurrent CRDT writes may have changed
        // the persisted assignment while the image was downloading.
        working = self.ensure_task_lease_commit(&working).await?;
        self.ensure_task_reservations(&working).await?;
        let creating = (working.execution_platform == ExecutionPlatform::MicroVm)
            .then(|| "preparing the microVM".to_owned());
        if !matches!(working.state, WorkloadPhase::Creating)
            || working.phase_reason != creating
            || working.phase_progress.is_some()
        {
            if !matches!(working.state, WorkloadPhase::Creating) {
                working.phase_version = working.phase_version.saturating_add(1);
            }
            working.state = WorkloadPhase::Creating;
            working.phase_reason = creating;
            working.phase_progress = None;
            working.updated_at = Utc::now().to_rfc3339();
            self.persist_spec(&working).await?;
            if let Err(err) = self
                .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(working.clone())))
                .await
            {
                warn!(
                    target: "task",
                    "failed to broadcast creating state for task {}: {err}",
                    working.id
                );
            }
        }

        let instance_name = format!("mantissa-{}", working.id);
        let instance_id = match self
            .launch_task_instance(&InstanceLaunchRequest {
                selected_runtime: Some(&prepared_image.selected),
                boot: prepared_image.boot.as_ref(),
                deadline: prepared_image.deadline,
                task_epoch: working.task_epoch,
                launch_attempt: working.launch_attempt,
                slot_ids: &working.slot_ids,
                sandbox_policy: working
                    .resolved_execution
                    .as_ref()
                    .and_then(|resolved| resolved.sandbox_policy.as_ref())
                    .or(working.sandbox_policy.as_ref()),
                execution_assignment: working.execution_assignment.as_ref(),
                task_id: working.id,
                task_name: &working.name,
                instance_name: &instance_name,
                image: &prepared_image.image,
                execution_platform: working.execution_platform,
                isolation_mode: working.isolation_mode,
                isolation_profile: working.isolation_profile.as_deref(),
                required_features: &runtime_requirements(&working).feature_flags,
                command: &working.command,
                tty: working.tty,
                cpu_millis: working.cpu_millis,
                memory_bytes: working.memory_bytes,
                gpu: &working.gpu,
                gpu_device_ids: &working.gpu_device_ids,
                env: &working.env,
                secret_files: &working.secret_files,
                volume_mounts: &working.volumes,
                networks: &working.networks,
                ports: &working.ports,
                owner: working.owner.as_ref(),
            })
            .await
        {
            Ok(instance_id) => instance_id,
            Err(err) => {
                if matches!(
                    err.downcast_ref::<RuntimeError>(),
                    Some(RuntimeError::CleanupPending(_))
                ) {
                    return Err(err);
                }

                let err = if is_volume_access_error(&err) {
                    self.mark_task_volume_unavailable(working, err).await
                } else {
                    self.mark_task_failed(working, err).await
                };
                return Err(err);
            }
        };

        {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.insert(working.id, instance_id.clone());
        }

        // Stop-path updates may race with launch while create/start/attach is in-flight.
        // Re-read desired state before committing Running so stop/remove intent always wins.
        match self.load_spec(working.id).await {
            Ok(latest) => {
                if matches!(
                    latest.state,
                    WorkloadPhase::Stopping | WorkloadPhase::Stopped | WorkloadPhase::Failed
                ) || latest.node_id != self.local_node_id
                    || latest.sandbox_expired()
                    || self.should_block_local_service_runtime(&latest)
                {
                    self.abort_launched_instance(working.id, &instance_id).await;
                    return Ok(());
                }
                working = latest;
            }
            Err(_) => {
                self.abort_launched_instance(working.id, &instance_id).await;
                return Ok(());
            }
        }

        if !matches!(working.state, WorkloadPhase::Running) {
            working.phase_version = working.phase_version.saturating_add(1);
        }
        working.state = WorkloadPhase::Running;
        working.phase_reason = None;
        working.phase_progress = None;
        working.created_at = Utc::now().to_rfc3339();
        working.updated_at = Utc::now().to_rfc3339();
        working.node_id = self.local_node_id;
        working.node_name = self.local_node_name.clone();

        if let Err(err) = self.persist_spec(&working).await {
            warn!(
                target: "task",
                "failed to persist running state for task {}: {err}",
                working.id
            );
            self.rollback_instance_launch(&instance_id, "commit rollback")
                .await;
            let err = err.context("task state commit failed after instance launch");
            let err = self.mark_task_failed(working, err).await;
            return Err(err);
        }

        let _ = self
            .finalize_running_task_post_commit(&working, Some(&instance_id), false, false)
            .await;

        Ok(())
    }

    /// Publishes one committed running workload update and refreshes runtime networking metadata.
    ///
    /// The batch and single-task launch paths both call this helper so gossip behavior and
    /// post-commit attachment refresh cannot drift across code paths.
    pub(super) async fn finalize_running_task_post_commit(
        &self,
        spec: &WorkloadSpec,
        instance_id: Option<&RuntimeInstanceRef>,
        best_effort_gossip: bool,
        update_instance_cache: bool,
    ) {
        if best_effort_gossip {
            if let Err(err) = self
                .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
                .await
            {
                warn!(
                    target: "task",
                    "failed to record workload gossip for {}: {err}",
                    spec.name
                );
            }
        } else if let Err(err) = self
            .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
            .await
        {
            warn!(
                target: "task",
                "failed to enqueue workload gossip for {}: {err}",
                spec.name
            );
        }

        if let Some(instance_id) = instance_id {
            if let Err(err) = self
                .ensure_runtime_attachments(
                    spec.id,
                    instance_id,
                    &spec.networks,
                    spec.service_owner(),
                )
                .await
            {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "failed to refresh attachments after running commit: {err:#}"
                );
            }

            if update_instance_cache {
                let mut guard = self.local_state.local_instances.lock().await;
                guard.insert(spec.id, instance_id.clone());
            }
        }

        if let Err(err) = self.publish_task_volume_mounts(spec).await {
            warn!(
                target: "task",
                task = %spec.id,
                "failed to publish local volume mounts after running commit: {err:#}"
            );
        }
    }

    /// Stops and removes a launched runtime instance best-effort when one launch stage must roll back.
    pub(super) async fn rollback_instance_launch(
        &self,
        instance_id: &RuntimeInstanceRef,
        reason: &str,
    ) {
        if let Err(stop_err) = self
            .stop_instance_bounded(instance_id, Duration::from_secs(10))
            .await
        {
            warn!(
                target: "task",
                instance = %instance_id.handle,
                reason,
                "failed to stop runtime instance during launch rollback: {stop_err}"
            );
        }
        if let Err(remove_err) = self
            .remove_instance_bounded(instance_id, true, true, Duration::from_secs(10))
            .await
        {
            warn!(
                target: "task",
                instance = %instance_id.handle,
                reason,
                "failed to remove runtime instance during launch rollback: {remove_err}"
            );
        }
    }

    /// Best-effort rollback when startup raced with a newer stop/remove intent.
    async fn abort_launched_instance(&self, task_id: Uuid, instance_id: &RuntimeInstanceRef) {
        self.local_state
            .local_instances
            .lock()
            .await
            .remove(&task_id);
        self.local_state
            .liveness_probes
            .lock()
            .await
            .remove(&task_id);
        self.rollback_instance_launch(instance_id, "launch aborted")
            .await;
    }

    /// Resolves an existing instance identifier when a create call hit a name conflict.
    pub(super) async fn resolve_existing_runtime_instance(
        &self,
        instance_name: &str,
        requirements: &RuntimeSupportContract,
    ) -> Result<Option<RuntimeInstanceRef>, RuntimeError> {
        self.runtime
            .runtime_set
            .inspect_named_instance(instance_name, requirements)
            .await
            .map(|runtime| {
                runtime.map(|discovered| {
                    canonicalize_runtime_ref(&discovered.runtime, &discovered.info)
                })
            })
    }

    /// Ensures that a locally tracked task has completely stopped and released resources.
    pub(super) async fn ensure_task_stopped(
        &self,
        spec: WorkloadSpec,
    ) -> Result<(), anyhow::Error> {
        // Session teardown must inspect and remove the VM even after restart.
        // An empty instance map cannot prove that the jail and disk are released.
        let mut needs_runtime_stop = spec.agent_vm().is_some()
            || spec.sandbox_expiry().is_some()
            || self
                .local_state
                .local_instances
                .lock()
                .await
                .contains_key(&spec.id);

        if !needs_runtime_stop {
            // After a daemon restart the in-memory cache is empty, so inspect by name
            // before declaring the task instance-less.
            let instance_name = format!("mantissa-{}", spec.id);
            match self
                .resolve_existing_runtime_instance(&instance_name, &runtime_requirements(&spec))
                .await
            {
                Ok(Some(runtime)) => {
                    let info = self
                        .runtime
                        .runtime_set
                        .inspect_instance(&runtime)
                        .await
                        .map_err(anyhow::Error::from)?;
                    let running = info.state.running.unwrap_or(false);
                    if running {
                        let mut guard = self.local_state.local_instances.lock().await;
                        guard.insert(spec.id, canonicalize_runtime_ref(&runtime, &info));
                        needs_runtime_stop = true;
                    }
                }
                Ok(None) => {}
                Err(err) => {
                    warn!(
                        target: "task",
                        task = %spec.id,
                        "failed to inspect runtime instance while stopping task: {err}"
                    );
                }
            }
        }

        if !needs_runtime_stop {
            let mut slot_ids = spec.slot_ids.clone();
            if slot_ids.is_empty()
                && let Some(slot_id) = spec.slot_id
            {
                slot_ids.push(slot_id);
            }
            for slot_id in slot_ids {
                if let Err(err) = self.release_slot(slot_id).await {
                    warn!(
                        target: "task",
                        task = %spec.id,
                        slot_id,
                        "failed to release slot while removing instance-less task: {err}"
                    );
                }
            }
            self.cleanup_secret_artifacts(spec.id).await;
            self.unpublish_task_volume_mounts(&spec)
                .await
                .with_context(|| {
                    format!(
                        "failed to unpublish local volume mounts for instance-less task {}",
                        spec.id
                    )
                })?;
            if let Err(err) = self
                .teardown_runtime_attachments(spec.id, HashSet::new(), true)
                .await
            {
                warn!(
                    target: "task",
                    "failed to cleanup attachments for instance-less task {}: {err}",
                    spec.id
                );
            }
            self.remove_spec_through_epoch(spec.id, spec.task_epoch)
                .await?;
            self.enqueue_gossip(WorkloadEvent::Remove {
                id: spec.id,
                task_epoch: spec.task_epoch,
            })
            .await?;
            self.cleanup_orphaned_slots().await;
            if let Err(err) = self.cleanup_orphaned_local_attachments().await {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "failed to run orphaned attachment cleanup for instance-less task: {err}"
                );
            }
            return Ok(());
        }

        let mut working = spec.clone();
        if matches!(working.state, WorkloadPhase::Stopped) {
            // Force a stop pass even if the persisted state already says "stopped".
            working.state = WorkloadPhase::Stopping;
            working.phase_reason = None;
            working.phase_progress = None;
        }
        let _ = self.perform_local_stop(working).await?;
        Ok(())
    }

    /// Reconciles the desired state of a locally owned task with the actual instance state.
    pub(super) async fn reconcile_local_task(
        &self,
        spec: WorkloadSpec,
    ) -> Result<(), anyhow::Error> {
        let Some(spec) = self.prepare_grouped_task_for_reconcile(spec).await? else {
            return Ok(());
        };

        if let Some(expiry) = spec.sandbox_expiry() {
            if spec.sandbox_expired()
                || matches!(spec.state, WorkloadPhase::Failed | WorkloadPhase::Exited(_))
            {
                return self.ensure_task_stopped(spec).await;
            }

            self.local_state
                .sandbox_deadlines
                .lock()
                .insert((expiry, spec.id));
        }

        match spec.state {
            WorkloadPhase::Pending | WorkloadPhase::Pulling | WorkloadPhase::Creating => {
                self.ensure_task_running(spec).await
            }
            WorkloadPhase::VolumeUnavailable
                if spec.slot_ids.is_empty() && spec.slot_id.is_none() =>
            {
                // This task cannot restart in place. Its service controller will replace it
                // through normal scheduling, while standalone callers may stop and resubmit it.
                Ok(())
            }
            WorkloadPhase::VolumeUnavailable => self.ensure_task_running(spec).await,
            WorkloadPhase::Running => self.ensure_task_running(spec).await,
            WorkloadPhase::Stopping | WorkloadPhase::Stopped => {
                self.ensure_task_stopped(spec).await
            }
            WorkloadPhase::Paused
            | WorkloadPhase::Failed
            | WorkloadPhase::Exited(_)
            | WorkloadPhase::Unknown => {
                self.local_state
                    .local_instances
                    .lock()
                    .await
                    .remove(&spec.id);
                self.local_state
                    .liveness_probes
                    .lock()
                    .await
                    .remove(&spec.id);
                Ok(())
            }
        }
    }

    /// Gates grouped task reconciliation on the durable all-or-nothing admission decision.
    async fn prepare_grouped_task_for_reconcile(
        &self,
        mut spec: WorkloadSpec,
    ) -> Result<Option<WorkloadSpec>, anyhow::Error> {
        let Some(group_id) = spec.admission_group_id else {
            return Ok(Some(spec));
        };
        let Some(record) = self.load_admission_group_record(group_id).await? else {
            if matches!(spec.admission_state, WorkloadAdmissionState::PendingGroup)
                && self.cleanup_expired_pending_group(&spec).await?
            {
                return Ok(None);
            }
            debug!(
                target: "task",
                "skipping task {} ({}) while admission group {group_id} has no durable decision",
                spec.name,
                spec.id
            );
            return Ok(None);
        };

        if record.phase.requires_abort() {
            self.cleanup_aborted_group_member(&spec, &record).await?;
            return Ok(None);
        }

        if matches!(record.phase, WorkloadAdmissionGroupPhase::Preparing) {
            if record.is_preparing_expired(super::unix_ms(Utc::now())) {
                let record = self
                    .abort_admission_group_record(
                        &record,
                        "preparing gang admission expired before commit decision",
                    )
                    .await;
                self.cleanup_aborted_group_member(&spec, &record).await?;
                return Ok(None);
            }
            debug!(
                target: "task",
                "skipping task {} ({}) while admission group {group_id} is preparing",
                spec.name,
                spec.id
            );
            return Ok(None);
        }

        if !record.phase.allows_adoption() {
            return Ok(None);
        }

        if matches!(spec.admission_state, WorkloadAdmissionState::PendingGroup) {
            spec.admission_state = WorkloadAdmissionState::GroupCommitted;
            spec.lease_id = None;
            spec.lease_coordinator_node_id = None;
            spec.updated_at = Utc::now().to_rfc3339();
            self.persist_spec(&spec).await?;
            self.enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
                .await?;
        }

        Ok(Some(spec))
    }

    /// Applies an abort decision to one local group member and releases its scheduler state.
    async fn cleanup_aborted_group_member(
        &self,
        spec: &WorkloadSpec,
        record: &WorkloadAdmissionGroupRecord,
    ) -> Result<(), anyhow::Error> {
        let group_id = record.id;
        if let Err(err) = self
            .core
            .scheduler
            .abort_task_lease_group(record.coordinator_node_id, group_id)
            .await
        {
            warn!(
                target: "task",
                "failed to abort admission group {group_id} while cleaning task {}: {err}",
                spec.id
            );
        }

        if matches!(
            spec.state,
            WorkloadPhase::Pulling
                | WorkloadPhase::Creating
                | WorkloadPhase::VolumeUnavailable
                | WorkloadPhase::Running
                | WorkloadPhase::Stopping
        ) {
            if let Err(err) = self.ensure_task_stopped(spec.clone()).await {
                warn!(
                    target: "task",
                    task = %spec.id,
                    group = %group_id,
                    "failed to stop aborted admission group member: {err}"
                );
                return Err(err);
            }
        } else {
            self.remove_spec_through_epoch(spec.id, spec.task_epoch)
                .await
                .with_context(|| {
                    format!(
                        "failed to remove aborted admission group task {} ({})",
                        spec.name, spec.id
                    )
                })?;
            if let Err(err) = self
                .enqueue_gossip_best_effort(WorkloadEvent::Remove {
                    id: spec.id,
                    task_epoch: spec.task_epoch,
                })
                .await
            {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "failed to gossip aborted admission group task removal: {err}"
                );
            }
        }

        debug!(
            target: "task",
            group = %group_id,
            task = %spec.id,
            phase = ?record.phase,
            "cleaned local member of aborted admission group"
        );
        Ok(())
    }

    /// Removes a stale pending admission row once its prepared leases can no longer commit.
    async fn cleanup_expired_pending_group(
        &self,
        spec: &WorkloadSpec,
    ) -> Result<bool, anyhow::Error> {
        let Some(group_id) = spec.admission_group_id else {
            return Ok(false);
        };
        let Some(observed_at) = parse_task_timestamp(&spec.updated_at, &spec.created_at) else {
            return Ok(false);
        };
        let Ok(ttl_ms) = i64::try_from(DEFAULT_PREPARED_LEASE_TTL_MS) else {
            return Ok(false);
        };
        let Some(expires_at) = observed_at.checked_add_signed(ChronoDuration::milliseconds(ttl_ms))
        else {
            return Ok(false);
        };
        if expires_at > Utc::now() {
            return Ok(false);
        }

        let coordinator = spec.lease_coordinator_node_id.unwrap_or(self.local_node_id);
        if let Err(err) = self
            .core
            .scheduler
            .abort_task_lease_group(coordinator, group_id)
            .await
        {
            warn!(
                target: "task",
                "failed to abort expired pending admission group {group_id} for task {}: {err}",
                spec.id
            );
        }
        self.remove_spec_through_epoch(spec.id, spec.task_epoch)
            .await
            .with_context(|| format!("failed to remove expired pending group task {}", spec.id))?;
        debug!(
            target: "task",
            "removed expired pending admission group task {} ({})",
            spec.name,
            spec.id
        );
        Ok(true)
    }

    /// Returns one decoded task spec from the local cache when it still matches the store clock.
    fn cached_spec(&self, id: Uuid, change_clock: u64) -> Option<WorkloadSpec> {
        let guard = self.local_state.workload_spec_cache.lock();
        guard
            .get(&id)
            .filter(|entry| entry.change_clock == change_clock)
            .map(|entry| entry.spec.clone())
    }

    /// Records one decoded task spec so repeated lookups can reuse it until the store changes.
    fn cache_spec(&self, change_clock: u64, spec: WorkloadSpec) {
        let mut guard = self.local_state.workload_spec_cache.lock();
        guard.insert(
            spec.id,
            super::CachedWorkloadSpecEntry { change_clock, spec },
        );
    }

    /// Removes one task from the decoded spec cache after delete paths.
    fn evict_cached_spec(&self, id: Uuid) {
        let mut guard = self.local_state.workload_spec_cache.lock();
        guard.remove(&id);
    }

    /// Returns one decoded full-store index when it still matches the current store clock.
    fn cached_workload_value_index(
        &self,
        change_clock: u64,
    ) -> Option<Arc<HashMap<Uuid, WorkloadValue>>> {
        let guard = self.local_state.workload_value_index.lock();
        guard
            .as_ref()
            .filter(|entry| entry.change_clock == change_clock)
            .map(|entry| entry.workload_values.clone())
    }

    /// Records one decoded full-store index for repeated periodic scans under the same store clock.
    fn cache_workload_value_index(
        &self,
        change_clock: u64,
        workload_values: Arc<HashMap<Uuid, WorkloadValue>>,
    ) {
        let mut guard = self.local_state.workload_value_index.lock();
        *guard = Some(super::CachedWorkloadValueIndex {
            change_clock,
            workload_values,
        });
    }

    /// Loads and decodes the full workload store once, then reuses it until the store changes.
    pub(super) async fn load_workload_value_index(
        &self,
    ) -> Result<Arc<HashMap<Uuid, WorkloadValue>>, anyhow::Error> {
        let change_clock = self.core.store.change_clock();
        if let Some(workload_values) = self.cached_workload_value_index(change_clock) {
            return Ok(workload_values);
        }

        let (entries, _) = self
            .core
            .store
            .load_all()
            .map_err(|e| anyhow::anyhow!("workload store load_all failed: {e}"))?;

        let mut workload_values = HashMap::with_capacity(entries.len());
        let mut invalid_ids = Vec::new();
        for (key, snapshot) in entries {
            let id = key.to_uuid();
            if let Some(value) = select_best_workload_value(snapshot.as_slice()) {
                workload_values.insert(id, value);
            } else if select_best_admission_group_record(snapshot.as_slice()).is_none()
                && crate::workload::model::select_best_service_generation_progress_record(
                    snapshot.as_slice(),
                )
                .is_none()
            {
                invalid_ids.push(id);
            }
        }

        let workload_values = Arc::new(workload_values);
        if invalid_ids.is_empty() {
            self.cache_workload_value_index(change_clock, workload_values.clone());
        } else {
            for id in invalid_ids {
                self.evict_cached_spec(id);
            }
        }

        Ok(workload_values)
    }

    /// Attempts to load the current persisted spec for a task by identifier.
    ///
    /// This is used by idempotent launch paths that must distinguish an absent
    /// task from a store failure. Missing rows are safe to create, while lookup
    /// failures must be surfaced so callers do not accidentally launch duplicate
    /// work when the local store is unhealthy.
    pub(super) async fn try_load_spec(
        &self,
        id: Uuid,
    ) -> Result<Option<WorkloadSpec>, anyhow::Error> {
        let change_clock = self.core.store.change_clock();
        if let Some(spec) = self.cached_spec(id, change_clock) {
            return Ok(Some(spec));
        }

        if let Some(workload_values) = self.cached_workload_value_index(change_clock)
            && let Some(value) = workload_values.get(&id)
        {
            let spec = value_to_spec(id, value.clone());
            self.cache_spec(change_clock, spec.clone());
            return Ok(Some(spec));
        }

        let key = UuidKey::from(id);
        let Some(snapshot) = self
            .core
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow::anyhow!("task lookup failed: {e}"))?
        else {
            return Ok(None);
        };

        let Some(value) = select_best_workload_value(snapshot.as_slice()) else {
            return Ok(None);
        };
        let spec = value_to_spec(id, value);
        self.cache_spec(change_clock, spec.clone());
        Ok(Some(spec))
    }

    /// Loads the current persisted spec for a task by identifier.
    pub(super) async fn load_spec(&self, id: Uuid) -> Result<WorkloadSpec, anyhow::Error> {
        let Some(spec) = self.try_load_spec(id).await? else {
            return Err(anyhow::anyhow!("unknown task {id}"));
        };
        Ok(spec)
    }

    /// Reconciles the runtime inventory with the workload store so stale instances are adopted or removed.
    ///
    /// Returns the same snapshot for running-task repair, excluding instances removed during adoption.
    /// This is the primary defense against daemon restarts that leave instances running without
    /// corresponding in-memory tracking. By comparing the local instance list against the latest
    /// task assignments, we either adopt the instance (if still owned locally) or stop it.
    pub(super) async fn reconcile_local_runtime_inventory(
        &self,
    ) -> Result<RuntimeInventory, anyhow::Error> {
        const UNOWNED_TASK_GRACE_SECS: i64 = 5;

        let snapshot = self
            .runtime
            .runtime_set
            .inventory(RuntimeListScope::WorkloadsAndChecks)
            .await;
        let mut instances = snapshot.instances;

        // A running helper must never count as a running workload, even
        // when removal fails or the launch still owns the check.
        for check in instances.extract_if(.., |instance| {
            instance.runtime.backend_kind == "docker"
                && docker::is_sandbox_check(&instance.info.labels)
        }) {
            let Some(task_id) = docker::local_check_workload(&check.info, self.local_node_id)
            else {
                continue;
            };

            // Both initial launches and restarts hold this guard while
            // Docker creates, runs and removes their disposable check.
            let Some(_guard) = self.try_begin_reconcile(task_id).await else {
                continue;
            };

            if let Err(error) = self
                .remove_instance_bounded(&check.runtime, true, true, Duration::from_secs(5))
                .await
            {
                warn!(target: "task", task = %task_id, "failed to remove abandoned sandbox check: {error:#}");
            }
        }

        let task_index = self.load_workload_value_index().await?;
        let mut inventory = RuntimeInventory::from_instances(instances.iter().filter(|instance| {
            let workload =
                Self::runtime_workload_id(&instance.info).and_then(|id| task_index.get(&id));
            RuntimeInventory::matches_assignment(instance, workload)
        }));
        inventory.unavailable_backends = snapshot.failed_backends.into_keys().collect();

        for instance in instances {
            let Some(task_id) = Self::runtime_workload_id(&instance.info) else {
                continue;
            };
            let Some(_reconcile_guard) = self.try_begin_reconcile(task_id).await else {
                continue;
            };

            let Some(value) = task_index.get(&task_id).cloned() else {
                inventory.remove(&instance);
                self.stop_unowned_instance(task_id, &instance, true, None)
                    .await;
                continue;
            };

            if !RuntimeInventory::matches_assignment(&instance, Some(&value)) {
                warn!(target: "task", task = %task_id, backend = instance.runtime.backend_kind, "ignoring runtime instance on a backend outside its saved assignment");
                continue;
            }

            if value.node_id != self.local_node_id {
                if workload_value_recent(&value, UNOWNED_TASK_GRACE_SECS) {
                    continue;
                }
                inventory.remove(&instance);
                self.stop_unowned_instance(task_id, &instance, false, Some(&value))
                    .await;
                continue;
            }

            let spec = value_to_spec(task_id, value.clone());

            // A stale runtime must not pass the running-task check below or
            // become the target of an exec or cleanup request after recovery.
            if spec.sandbox_expiry().is_some()
                && !super::launch::matches_sandbox_launch(&spec, &instance.info)
            {
                inventory.remove(&instance);
                continue;
            }

            // A failed launch can leave a live container holding its GPUs.
            // Preserve exited containers for log inspection.
            let live_gpu_container =
                !spec.gpu.is_empty() && RuntimeTerminal::from_inspect(&instance.info).is_none();
            if matches!(spec.state, WorkloadPhase::Exited(_) | WorkloadPhase::Failed)
                && (spec.execution_platform == ExecutionPlatform::MicroVm || live_gpu_container)
            {
                inventory.remove(&instance);
                if let Err(error) = self
                    .remove_instance_bounded(&instance.runtime, true, true, Duration::from_secs(10))
                    .await
                {
                    warn!(target: "task", task = %task_id, "failed to clean up terminal workload: {error:#}");
                }
                continue;
            }

            if value.admission_group_id.is_some()
                && !self.admission_group_allows_adoption(&spec).await?
            {
                inventory.remove(&instance);
                self.stop_unowned_instance(task_id, &instance, false, Some(&value))
                    .await;
                continue;
            }

            let instance_id = canonicalize_runtime_ref(&instance.runtime, &instance.info);
            {
                let mut guard = self.local_state.local_instances.lock().await;
                guard.insert(task_id, instance_id.clone());
            }

            // Keep the VMM handle so the next reconcile can inspect the same boot.
            // Traffic readiness requires a confirmed running application.
            if spec.execution_platform == ExecutionPlatform::MicroVm
                && spec.state == WorkloadPhase::Running
                && !Self::instance_is_running(&instance.info)
            {
                if !spec.networks.is_empty() {
                    self.withdraw_unreachable_guest_attachments(task_id).await?;
                }
                continue;
            }

            if value.state == WorkloadPhase::Running
                && self.uses_retired_resolver(&spec, &instance.info).await
            {
                if let Some(_guard) = self.try_begin_stop(task_id).await {
                    match self.stop_local_task_resources(&spec, false).await {
                        Ok(()) => inventory.remove(&instance),
                        Err(error) => {
                            warn!(target: "task", task = %task_id, "failed to stop instance using a retired resolver: {error:#}")
                        }
                    }
                }
                continue;
            }

            if matches!(value.state, WorkloadPhase::Running)
                && !value.volumes.is_empty()
                && let Err(err) = self.publish_task_volume_mounts(&spec).await
            {
                inventory.remove(&instance);
                self.mark_task_volume_unavailable(spec, err).await;
                continue;
            }

            if matches!(value.state, WorkloadPhase::Running)
                && !value.networks.is_empty()
                && self
                    .attachments_need_refresh(task_id, &value.networks, workload_revision(&value))
                    .await?
                && let Err(err) = self
                    .ensure_runtime_attachments(
                        task_id,
                        &instance_id,
                        &value.networks,
                        value.service_owner(),
                    )
                    .await
            {
                warn!(
                    target: "task",
                    task = %task_id,
                    instance = %instance_id.handle,
                    "failed to refresh attachments while adopting runtime instance: {err:#}"
                );
            }

            // Service tasks deliberately stage attachment publication behind a
            // separate traffic bit so rollouts can cut over only after a
            // replacement is ready. After daemon restart, inventory adoption
            // can recreate those attachment rows, but no rollout path re-runs
            // to flip the publication bit back on. Recheck publication here so
            // restarted discovery and NodePort can see already-running service
            // backends again.
            if matches!(value.state, WorkloadPhase::Running)
                && value.service_owner().is_some()
                && !value.networks.is_empty()
                && let Err(err) = self.ensure_task_service_traffic_ready(task_id).await
            {
                warn!(
                    target: "task",
                    task = %task_id,
                    "failed to restore service traffic publication while adopting runtime instance: {err:#}"
                );
            }
        }

        Ok(inventory)
    }

    /// DNS servers and the microVM gateway are fixed at launch. Wait for the replacement
    /// listener before restarting an instance that still has the old resolver configured.
    async fn uses_retired_resolver(&self, spec: &WorkloadSpec, runtime: &RuntimeInfo) -> bool {
        let Some(controller) = &self.networking.network_controller else {
            return false;
        };

        for network in &spec.networks {
            let label = format!("mantissa.resolver.{network}");
            let Some(configured) = runtime.labels.get(&label) else {
                continue;
            };
            if let Some(bound) = controller.local_resolver_address(*network).await
                && configured != &bound.to_string()
            {
                return true;
            }
        }
        false
    }

    /// Decide whether local attachments should be refreshed for the given task.
    async fn attachments_need_refresh(
        &self,
        task_id: Uuid,
        networks: &[Uuid],
        revision: Option<&str>,
    ) -> Result<bool, anyhow::Error> {
        let existing = self
            .networking
            .network_registry
            .list_attachments_for_task(task_id)
            .context("list attachments for inventory refresh")?;
        let mut index: HashMap<Uuid, NetworkAttachmentValue> = HashMap::new();
        for attachment in existing {
            index.entry(attachment.network_id).or_insert(attachment);
        }

        for network_id in networks {
            let Some(attachment) = index.get(network_id) else {
                return Ok(true);
            };
            if attachment.node_id != self.local_node_id {
                return Ok(true);
            }
            if !matches!(
                attachment.state,
                NetworkAttachmentState::Ready | NetworkAttachmentState::Configuring
            ) {
                return Ok(true);
            }
            if let Some(revision) = revision
                && attachment.task_updated_at.as_deref() != Some(revision)
            {
                return Ok(true);
            }
            // Persisted attachment rows can survive a daemon restart even when the kernel-side
            // host veth vanished. Treat that as drift so inventory adoption re-runs attachment
            // provisioning before service discovery starts probing the backend again.
            if !self
                .networking
                .attachment_provisioner
                .attachment_exists(attachment.id)
                .await
                .context("check attachment presence for inventory refresh")?
            {
                return Ok(true);
            }
        }

        Ok(false)
    }

    /// Stops an unowned runtime and withdraws its local resources without changing replicated task state.
    async fn stop_unowned_instance(
        &self,
        task_id: Uuid,
        runtime: &RuntimeDiscoveredInstance,
        remove_attachments: bool,
        task_value: Option<&WorkloadValue>,
    ) {
        {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.remove(&task_id);
        }

        if let Err(err) = self.set_task_traffic_published(task_id, false).await {
            warn!(
                target: "task",
                task = %task_id,
                "failed to withdraw task traffic before stopping unowned runtime: {err:#}"
            );
        }

        match self
            .stop_instance_bounded(
                &runtime.runtime,
                self.effective_task_stop_timeout(
                    task_value.and_then(|value| value.termination_grace_period_secs),
                ),
            )
            .await
        {
            Ok(_) => {}
            Err(err) => {
                warn!(
                    target: "task",
                    "failed to stop unowned instance {} for task {task_id}: {err}",
                    runtime.runtime.handle
                );
            }
        }

        if let Err(err) = self
            .remove_instance_bounded(&runtime.runtime, false, true, Duration::from_secs(10))
            .await
        {
            warn!(
                target: "task",
                "failed to remove unowned instance {} for task {task_id}: {err}",
                runtime.runtime.handle
            );
        }

        self.cleanup_secret_artifacts(task_id).await;
        if let Some(value) = task_value
            && !value.volumes.is_empty()
            && let Err(err) = self
                .unpublish_task_volume_mounts_for_task(task_id, &value.volumes)
                .await
        {
            warn!(
                target: "task",
                task = %task_id,
                "failed to unpublish local volume mounts while stopping unowned runtime: {err:#}"
            );
        }
        if remove_attachments {
            if let Err(err) = self
                .teardown_runtime_attachments(task_id, HashSet::new(), true)
                .await
            {
                warn!(
                    target: "task",
                    "failed to teardown attachments for unowned task {task_id}: {err}"
                );
            }

            if let Err(err) = self.cleanup_orphaned_local_attachments().await {
                warn!(
                    target: "task",
                    task = %task_id,
                    "failed to run orphaned attachment cleanup after unowned stop: {err}"
                );
            }
        } else if let Err(err) = self.teardown_local_attachment_records(task_id).await {
            warn!(
                target: "task",
                task = %task_id,
                "failed to teardown local attachment records for unowned task: {err}"
            );
        }
    }

    /// Periodically reconciles all locally owned tasks so missed gossip updates still apply.
    pub(super) async fn reconcile_local_tasks(&self) -> Result<(), anyhow::Error> {
        // Serialize the inventory scan with shutdown admission. Tasks spawned by this scan claim
        // the same read side in `ensure_task_running`, so they either finish before shutdown or
        // observe the monotonic closed gate without mutating durable task state.
        let _launch_guard = self.local_state.local_launch_barrier.read().await;
        if self
            .local_state
            .shutdown_started
            .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }

        if let Err(err) = self.core.scheduler.reap_expired_leases().await {
            warn!(
                target: "task",
                "failed to reap expired scheduler leases during reconcile: {err}"
            );
        }

        if let Err(err) = self.reconcile_admission_groups().await {
            warn!(
                target: "task",
                "failed to reconcile gang admission groups: {err}"
            );
        }

        let runtime_inventory = match self.reconcile_local_runtime_inventory().await {
            Ok(inventory) => Some(inventory),
            Err(err) => {
                warn!(target: "task", "failed to reconcile local instance inventory: {err}");
                None
            }
        };

        // Remove consumers left by a failed launch or lost final update before claiming task
        // reconcile guards below. Otherwise the task that needs the cleanup can starve its own
        // level repair on every periodic pass.
        for error in self.reconcile_stale_replicated_volume_publications().await {
            warn!(
                target: "task",
                "failed to reconcile stale replicated-volume publication: {error}"
            );
        }

        let task_index = self.load_workload_value_index().await?;
        let local_specs: Vec<WorkloadSpec> = task_index
            .iter()
            .filter(|(_, value)| value.node_id == self.local_node_id)
            .map(|(id, value)| value_to_spec(*id, value.clone()))
            .collect();

        // Rebuild deadlines from local assignments after a worker restart.
        {
            let mut deadlines = self.local_state.sandbox_deadlines.lock();
            deadlines.clear();
            deadlines.extend(
                local_specs
                    .iter()
                    .filter_map(|spec| Some((spec.sandbox_expiry()?, spec.id))),
            );
        }

        for spec in local_specs {
            let Some(reconcile_guard) = self.try_begin_reconcile(spec.id).await else {
                continue;
            };
            if matches!(spec.state, WorkloadPhase::Running)
                && !spec.sandbox_expired()
                && self
                    .refresh_running_task_from_runtime_inventory(&spec, runtime_inventory.as_ref())
                    .await
            {
                continue;
            }
            let manager = self.clone();
            let spec_for_reconcile = spec.clone();
            tokio::task::spawn_local(async move {
                let _reconcile_guard = reconcile_guard;
                if let Err(err) = manager
                    .reconcile_local_task(spec_for_reconcile.clone())
                    .await
                {
                    warn!(
                        target: "task",
                        "periodic reconcile failed for task {}: {err}",
                        spec_for_reconcile.id
                    );
                }
            });
        }

        if let Err(err) = self.reconcile_local_slot_reservations().await {
            warn!(
                target: "task",
                "failed to reconcile local scheduler reservations: {err}"
            );
        }

        Ok(())
    }

    /// Reconciles durable gang decisions so crashed coordinators converge to commit or abort.
    pub(super) async fn reconcile_admission_groups(&self) -> Result<(), anyhow::Error> {
        let records = self.load_admission_group_records().await?;
        if records.is_empty() {
            return Ok(());
        }

        let now_ms = super::unix_ms(Utc::now());
        let mut actionable = Vec::new();
        for record in records {
            let record = if record.is_preparing_expired(now_ms) {
                self.abort_admission_group_record(
                    &record,
                    "preparing gang admission expired before commit decision",
                )
                .await
            } else {
                record
            };
            if record.phase.requires_abort() {
                actionable.push(record);
            }
        }

        if actionable.is_empty() {
            return Ok(());
        }

        let task_index = self.load_workload_value_index().await?;
        for record in actionable {
            if record.target_node_ids.contains(&self.local_node_id)
                && let Err(err) = self
                    .core
                    .scheduler
                    .abort_task_lease_group(record.coordinator_node_id, record.id)
                    .await
            {
                warn!(
                    target: "task",
                    group = %record.id,
                    "failed to abort scheduler resources while reconciling admission group: {err}"
                );
            }

            for task_id in &record.workload_ids {
                let Some(value) = task_index.get(task_id) else {
                    continue;
                };
                if value.node_id != self.local_node_id {
                    continue;
                }
                if value.admission_group_id != Some(record.id) {
                    continue;
                }
                let spec = value_to_spec(*task_id, value.clone());
                self.cleanup_aborted_group_member(&spec, &record).await?;
            }
        }

        Ok(())
    }

    /// Refreshes a running task's local runtime cache from the latest inventory snapshot.
    async fn refresh_running_task_from_runtime_inventory(
        &self,
        spec: &WorkloadSpec,
        runtime_inventory: Option<&RuntimeInventory>,
    ) -> bool {
        if !spec.volumes.is_empty()
            && self
                .ensure_task_volumes_accessible(&spec.volumes)
                .await
                .is_err()
        {
            return false;
        }

        let Some(runtime_inventory) = runtime_inventory else {
            return false;
        };

        let cached = self
            .local_state
            .local_instances
            .lock()
            .await
            .get(&spec.id)
            .cloned();
        let backend_kind = spec
            .execution_assignment
            .as_ref()
            .map(|assignment| assignment.contract.backend_kind.as_str())
            .or_else(|| {
                cached
                    .as_ref()
                    .map(|instance| instance.backend_kind.as_str())
            });
        if backend_kind.map_or(!runtime_inventory.unavailable_backends.is_empty(), |kind| {
            runtime_inventory.unavailable_backends.contains(kind)
        }) {
            // A failed listing does not prove that the instance exited. Keep its ownership
            // and reservations until that backend can report its inventory again.
            return true;
        }

        if let Some(instance_id) = runtime_inventory.task_instances.get(&spec.id).cloned() {
            let mut guard = self.local_state.local_instances.lock().await;
            guard.insert(spec.id, instance_id);
            if !spec.volumes.is_empty()
                && let Err(err) = self.publish_task_volume_mounts(spec).await
            {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "failed to republish local volume mounts from runtime inventory: {err:#}"
                );
            }
            return true;
        }

        if let Some(instance_id) = cached
            && runtime_inventory.instance_ids.contains(&instance_id)
        {
            if !spec.volumes.is_empty()
                && let Err(err) = self.publish_task_volume_mounts(spec).await
            {
                warn!(
                    target: "task",
                    task = %spec.id,
                    "failed to republish local volume mounts from cached runtime inventory: {err:#}"
                );
            }
            return true;
        }

        false
    }

    /// Extracts the workload identifier published by the runtime instance metadata.
    fn runtime_workload_id(instance: &RuntimeInfo) -> Option<Uuid> {
        instance
            .labels
            .get("mantissa.workload_id")
            .and_then(|value| Uuid::parse_str(value).ok())
    }

    /// Reports whether one runtime listing row represents a running instance.
    fn instance_is_running(instance: &RuntimeInfo) -> bool {
        if matches!(instance.state.raw_status.as_deref(), Some(status) if status.eq_ignore_ascii_case("running"))
        {
            return true;
        }
        instance.status.starts_with("Up ")
            || instance.status.eq_ignore_ascii_case("up")
            || instance.status.eq_ignore_ascii_case("running")
    }

    /// Ensures the scheduler snapshot reserves slots and GPUs for locally running tasks so
    /// rollbacks or restarts cannot leave active instances unaccounted for.
    pub(super) async fn reconcile_local_slot_reservations(&self) -> Result<(), anyhow::Error> {
        const MAX_ATTEMPTS: usize = 5;

        let mut attempt = 0usize;
        loop {
            let snapshot = match self.core.scheduler.snapshot().await? {
                Some(snapshot) => snapshot,
                None => return Ok(()),
            };
            let task_index = self.load_workload_value_index().await?;
            let admission_groups: HashMap<Uuid, WorkloadAdmissionGroupPhase> = self
                .load_admission_group_records()
                .await?
                .into_iter()
                .map(|record| (record.id, record.phase))
                .collect();

            let runtime_slots = self.runtime.runtime_set.owned_slots()?;
            let mut desired: HashMap<SlotId, Uuid> = runtime_slots
                .iter()
                .map(|(slot, task)| (*slot, *task))
                .collect();
            let runtime_gpus = self.runtime.runtime_set.owned_gpus()?;
            let mut desired_gpus: HashMap<String, Uuid> = runtime_gpus
                .iter()
                .map(|(id, task)| (id.clone(), *task))
                .collect();

            // Keep the currently reserved local owner as a deterministic tie-breaker for
            // conflicting local task claims so reconciliation converges to one winner.
            let current_slot_owner: HashMap<SlotId, Uuid> = snapshot
                .slots
                .iter()
                .filter_map(|slot| match &slot.state {
                    SlotState::Reserved(reservation)
                        if reservation.owner == self.local_node_id
                            && reservation.task_id.is_some() =>
                    {
                        reservation.task_id.map(|task_id| (slot.slot_id, task_id))
                    }
                    _ => None,
                })
                .collect();
            let current_gpu_owner: HashMap<String, Uuid> = snapshot
                .gpu_devices
                .iter()
                .filter_map(|device| match &device.state {
                    GpuDeviceState::Reserved(reservation)
                        if reservation.owner == self.local_node_id
                            && reservation.task_id.is_some() =>
                    {
                        reservation
                            .task_id
                            .map(|task_id| (device.device_id.clone(), task_id))
                    }
                    _ => None,
                })
                .collect();

            let mut local_tasks: HashMap<Uuid, WorkloadValue> = HashMap::new();

            for (task_id, value) in task_index.iter() {
                if value.node_id != self.local_node_id {
                    continue;
                }
                if !task_requires_slots(&value.state) {
                    continue;
                }
                if let Some(group_id) = value.admission_group_id
                    && !admission_groups
                        .get(&group_id)
                        .is_some_and(|phase| phase.allows_adoption())
                {
                    continue;
                }
                if value.slot_ids.is_empty() {
                    continue;
                }

                local_tasks.insert(*task_id, value.clone());
            }

            let mut task_ids: Vec<Uuid> = local_tasks.keys().copied().collect();
            task_ids.sort_unstable();

            let mut conflicting_tasks: HashSet<Uuid> = HashSet::new();
            for task_id in task_ids {
                let Some(value) = local_tasks.get(&task_id) else {
                    continue;
                };

                for slot_id in &value.slot_ids {
                    if runtime_slots
                        .get(slot_id)
                        .is_some_and(|owner| *owner != task_id)
                    {
                        conflicting_tasks.insert(task_id);
                        continue;
                    }

                    let Some(existing) = desired.get(slot_id).copied() else {
                        desired.insert(*slot_id, task_id);
                        continue;
                    };

                    if existing == task_id {
                        continue;
                    }

                    let reserved = current_slot_owner.get(slot_id).copied();
                    let winner =
                        pick_conflict_task_winner(existing, task_id, &local_tasks, reserved);
                    let loser = if winner == existing {
                        task_id
                    } else {
                        existing
                    };
                    desired.insert(*slot_id, winner);
                    conflicting_tasks.insert(loser);
                    warn!(
                        target: "task",
                        slot_id = *slot_id,
                        task_a = %existing,
                        task_b = %task_id,
                        winner = %winner,
                        loser = %loser,
                        "slot conflict detected while reconciling reservations"
                    );
                }

                for device_id in &value.gpu_device_ids {
                    if runtime_gpus
                        .get(device_id)
                        .is_some_and(|owner| *owner != task_id)
                    {
                        conflicting_tasks.insert(task_id);
                        continue;
                    }

                    let Some(existing) = desired_gpus.get(device_id).copied() else {
                        desired_gpus.insert(device_id.clone(), task_id);
                        continue;
                    };

                    if existing == task_id {
                        continue;
                    }

                    let reserved = current_gpu_owner.get(device_id).copied();
                    let winner =
                        pick_conflict_task_winner(existing, task_id, &local_tasks, reserved);
                    let loser = if winner == existing {
                        task_id
                    } else {
                        existing
                    };
                    desired_gpus.insert(device_id.clone(), winner);
                    conflicting_tasks.insert(loser);
                    warn!(
                        target: "task",
                        device_id = device_id.as_str(),
                        task_a = %existing,
                        task_b = %task_id,
                        winner = %winner,
                        loser = %loser,
                        "gpu device conflict detected while reconciling reservations"
                    );
                }
            }

            if !conflicting_tasks.is_empty() {
                // Resolve local duplicate claimers eagerly so they stop re-contending on every
                // periodic reconcile tick.
                self.demote_conflicting_local_tasks(&local_tasks, &conflicting_tasks)
                    .await;
            }

            let mut release_slots = Vec::new();
            for slot in &snapshot.slots {
                let SlotState::Reserved(reservation) = &slot.state else {
                    continue;
                };
                if reservation.owner != self.local_node_id {
                    continue;
                }

                match desired.get(&slot.slot_id).copied() {
                    Some(task_id) if reservation.task_id == Some(task_id) => {}
                    _ => release_slots.push(slot.slot_id),
                }
            }

            let mut release_gpus = Vec::new();
            for device in &snapshot.gpu_devices {
                let GpuDeviceState::Reserved(reservation) = &device.state else {
                    continue;
                };
                if reservation.owner != self.local_node_id {
                    continue;
                }

                match desired_gpus.get(&device.device_id).copied() {
                    Some(task_id) if reservation.task_id == Some(task_id) => {}
                    _ => release_gpus.push(device.device_id.clone()),
                }
            }

            if !release_slots.is_empty() || !release_gpus.is_empty() {
                match self
                    .core
                    .scheduler
                    .reclaim_resources(snapshot.version, &release_slots, &release_gpus)
                    .await
                {
                    Ok(updated) if updated.version != snapshot.version => {
                        attempt = 0;
                        continue;
                    }

                    // A runtime still owns every candidate. Repair missing
                    // reservations now and retry cleanup on the next pass.
                    Ok(_) => {}
                    Err(SchedulerError::SnapshotMismatch { .. })
                    | Err(SchedulerError::SlotsNotReserved { .. })
                    | Err(SchedulerError::GpuDevicesNotReserved { .. })
                    | Err(SchedulerError::UnknownSlots { .. })
                    | Err(SchedulerError::UnknownGpuDevices { .. }) => {
                        attempt += 1;
                        if attempt >= MAX_ATTEMPTS {
                            warn!(
                                target: "task",
                                slots = ?release_slots,
                                gpus = ?release_gpus,
                                "resource release reconciliation exhausted retries"
                            );
                            return Ok(());
                        }
                        continue;
                    }
                    Err(err) => return Err(anyhow::anyhow!(err)),
                }
            }

            if desired.is_empty() && desired_gpus.is_empty() {
                return Ok(());
            }

            let mut requests = Vec::new();
            for slot in &snapshot.slots {
                let Some(task_id) = desired.get(&slot.slot_id).copied() else {
                    continue;
                };
                match &slot.state {
                    SlotState::Free => {
                        let group_id = local_tasks
                            .get(&task_id)
                            .and_then(|task| task.admission_group_id);
                        requests.push(SlotReservationRequest {
                            slot_id: slot.slot_id,
                            owner: self.local_node_id,
                            task_id: Some(task_id),
                            group_id,
                        });
                    }
                    SlotState::Leased(lease) => {
                        if lease.task_id != task_id {
                            warn!(
                                target: "task",
                                slot_id = slot.slot_id,
                                coordinator = %lease.coordinator_node_id,
                                lease_task = %lease.task_id,
                                expected_task = %task_id,
                                "slot needed by local task is leased for another pending task"
                            );
                        }
                    }
                    SlotState::Reserved(reservation) => {
                        if reservation.owner != self.local_node_id {
                            warn!(
                                target: "task",
                                slot_id = slot.slot_id,
                                owner = %reservation.owner,
                                "slot needed by local task is already reserved by another node"
                            );
                        }
                    }
                }
            }

            let mut gpu_requests = Vec::new();
            for device in &snapshot.gpu_devices {
                let Some(task_id) = desired_gpus.get(&device.device_id).copied() else {
                    continue;
                };
                match &device.state {
                    GpuDeviceState::Free => {
                        let group_id = local_tasks
                            .get(&task_id)
                            .and_then(|task| task.admission_group_id);
                        gpu_requests.push(GpuReservationRequest {
                            device_id: device.device_id.clone(),
                            owner: self.local_node_id,
                            task_id: Some(task_id),
                            group_id,
                        });
                    }
                    GpuDeviceState::Leased(lease) => {
                        if lease.task_id != task_id {
                            warn!(
                                target: "task",
                                device_id = device.device_id.as_str(),
                                coordinator = %lease.coordinator_node_id,
                                lease_task = %lease.task_id,
                                expected_task = %task_id,
                                "gpu device needed by local task is leased for another pending task"
                            );
                        }
                    }
                    GpuDeviceState::Reserved(reservation) => {
                        if reservation.owner != self.local_node_id {
                            warn!(
                                target: "task",
                                device_id = device.device_id.as_str(),
                                owner = %reservation.owner,
                                "gpu device needed by local task is already reserved by another node"
                            );
                        }
                    }
                }
            }

            if requests.is_empty() && gpu_requests.is_empty() {
                return Ok(());
            }

            match self
                .core
                .scheduler
                .reserve_resources(snapshot.version, requests, gpu_requests)
                .await
            {
                Ok(_) => return Ok(()),
                Err(SchedulerError::SnapshotMismatch { .. })
                | Err(SchedulerError::SlotsUnavailable { .. })
                | Err(SchedulerError::UnknownSlots { .. })
                | Err(SchedulerError::GpuDevicesUnavailable { .. })
                | Err(SchedulerError::UnknownGpuDevices { .. }) => {
                    attempt += 1;
                    if attempt >= MAX_ATTEMPTS {
                        warn!(
                            target: "task",
                            "resource reservation reconciliation exhausted retries"
                        );
                        return Ok(());
                    }
                    continue;
                }
                Err(err) => return Err(anyhow::anyhow!(err)),
            }
        }
    }

    /// Demotes local tasks that lost deterministic slot/GPU conflict resolution so they stop
    /// asserting stale resource claims and can be drained by the normal stop reconciliation path.
    async fn demote_conflicting_local_tasks(
        &self,
        local_tasks: &HashMap<Uuid, WorkloadValue>,
        conflicting_tasks: &HashSet<Uuid>,
    ) {
        let mut task_ids: Vec<Uuid> = conflicting_tasks.iter().copied().collect();
        task_ids.sort_unstable();

        for task_id in task_ids {
            let Some(value) = local_tasks.get(&task_id) else {
                continue;
            };
            if value.node_id != self.local_node_id {
                continue;
            }

            let mut spec = value_to_spec(task_id, value.clone());
            let mut changed = false;

            if !matches!(
                spec.state,
                WorkloadPhase::Stopping | WorkloadPhase::Stopped | WorkloadPhase::Failed
            ) {
                spec.phase_version = spec.phase_version.saturating_add(1);
                spec.state = WorkloadPhase::Stopping;
                spec.phase_reason =
                    Some("superseded by local slot conflict resolution".to_string());
                spec.phase_progress = None;
                changed = true;
            }

            if !spec.slot_ids.is_empty() || spec.slot_id.is_some() {
                spec.slot_ids.clear();
                spec.slot_id = None;
                changed = true;
            }

            if !spec.gpu_device_ids.is_empty() {
                spec.gpu_device_ids.clear();
                changed = true;
            }

            if !changed {
                continue;
            }

            spec.updated_at = Utc::now().to_rfc3339();
            if let Err(err) = self.persist_spec(&spec).await {
                warn!(
                    target: "task",
                    task = %task_id,
                    "failed to persist conflict demotion for local task: {err}"
                );
                continue;
            }
            if let Err(err) = self
                .enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
                .await
            {
                warn!(
                    target: "task",
                    task = %task_id,
                    "failed to gossip conflict demotion for local task: {err}"
                );
            }

            if let Some(reconcile_guard) = self.try_begin_reconcile(spec.id).await {
                let _reconcile_guard = reconcile_guard;
                if let Err(err) = self.reconcile_local_task(spec.clone()).await {
                    warn!(
                        target: "task",
                        task = %spec.id,
                        "failed to reconcile demoted conflicting task: {err}"
                    );
                }
            }
        }
    }
}

/// Returns true when the error chain represents a recoverable volume access problem.
pub(super) fn is_volume_access_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<VolumeAccessError>())
}

/// Returns true when a task value has been updated within the provided grace window.
fn workload_value_recent(value: &WorkloadValue, grace_secs: i64) -> bool {
    let anchor = chrono::DateTime::parse_from_rfc3339(&value.updated_at)
        .or_else(|_| chrono::DateTime::parse_from_rfc3339(&value.created_at));

    match anchor {
        Ok(anchor) => {
            let anchor = anchor.with_timezone(&Utc);
            Utc::now().signed_duration_since(anchor) < chrono::Duration::seconds(grace_secs)
        }
        Err(_) => false,
    }
}

/// Resolves the effective graceful-stop timeout for one task stop workflow.
fn task_stop_timeout(task_grace_period_secs: Option<u32>) -> Duration {
    Duration::from_secs(u64::from(task_grace_period_secs.unwrap_or(10)))
}

/// Computes the stop budget still available for the runtime backend.
fn remaining_stop_timeout(stop_deadline: Instant) -> Duration {
    stop_deadline.saturating_duration_since(Instant::now())
}

/// Returns true when a task state should retain scheduler slot reservations.
fn task_requires_slots(state: &WorkloadPhase) -> bool {
    matches!(
        state,
        WorkloadPhase::Pending
            | WorkloadPhase::Pulling
            | WorkloadPhase::Creating
            | WorkloadPhase::Running
            | WorkloadPhase::Paused
            | WorkloadPhase::Stopping
    )
}

/// Returns true when a requested phase update would regress lifecycle state due to stale work.
fn is_stale_phase_regression(current: &WorkloadPhase, requested: &WorkloadPhase) -> bool {
    match requested {
        WorkloadPhase::Pending => matches!(
            current,
            WorkloadPhase::Pulling
                | WorkloadPhase::Creating
                | WorkloadPhase::Running
                | WorkloadPhase::Paused
                | WorkloadPhase::Stopping
                | WorkloadPhase::Stopped
                | WorkloadPhase::Failed
                | WorkloadPhase::Exited(_)
                | WorkloadPhase::Unknown
        ),
        WorkloadPhase::Pulling => matches!(
            current,
            WorkloadPhase::Creating
                | WorkloadPhase::Running
                | WorkloadPhase::Paused
                | WorkloadPhase::Stopping
                | WorkloadPhase::Stopped
                | WorkloadPhase::Failed
                | WorkloadPhase::Exited(_)
                | WorkloadPhase::Unknown
        ),
        WorkloadPhase::Creating => matches!(
            current,
            WorkloadPhase::Running
                | WorkloadPhase::Paused
                | WorkloadPhase::Stopping
                | WorkloadPhase::Stopped
                | WorkloadPhase::Failed
                | WorkloadPhase::Exited(_)
                | WorkloadPhase::Unknown
        ),
        _ => false,
    }
}

/// Returns whether one lifecycle update is eligible for workload gossip.
///
/// This only suppresses repeated local progress updates. Routine service-owned lifecycle updates
/// are filtered in the dirty gossip buffer so all workload gossip callers share one policy gate.
fn should_gossip_task_phase_update(state_changed: bool, state: &WorkloadPhase) -> bool {
    if state_changed {
        return true;
    }

    !matches!(state, WorkloadPhase::Pulling | WorkloadPhase::Creating)
}

/// Selects one deterministic winner between two local tasks that currently claim the same
/// scheduler slot/GPU, preferring the already reserved owner when available.
fn pick_conflict_task_winner(
    current: Uuid,
    candidate: Uuid,
    tasks: &HashMap<Uuid, WorkloadValue>,
    reserved_owner: Option<Uuid>,
) -> Uuid {
    if let Some(owner) = reserved_owner
        && (owner == current || owner == candidate)
    {
        return owner;
    }

    let Some(current_value) = tasks.get(&current) else {
        return current.min(candidate);
    };
    let Some(candidate_value) = tasks.get(&candidate) else {
        return current.min(candidate);
    };

    let current_rank = conflict_state_rank(&current_value.state);
    let candidate_rank = conflict_state_rank(&candidate_value.state);
    match candidate_rank.cmp(&current_rank) {
        std::cmp::Ordering::Greater => candidate,
        std::cmp::Ordering::Less => current,
        std::cmp::Ordering::Equal => current.min(candidate),
    }
}

/// Produces a local conflict-resolution priority where actively serving states outrank
/// provisioning and teardown states.
fn conflict_state_rank(state: &WorkloadPhase) -> u8 {
    match state {
        WorkloadPhase::Running | WorkloadPhase::Paused => 4,
        WorkloadPhase::Creating | WorkloadPhase::Pulling => 3,
        WorkloadPhase::VolumeUnavailable | WorkloadPhase::Pending => 2,
        WorkloadPhase::Stopping => 1,
        WorkloadPhase::Stopped
        | WorkloadPhase::Failed
        | WorkloadPhase::Exited(_)
        | WorkloadPhase::Unknown => 0,
    }
}

/// Computes bounded exponential backoff with jitter for image pull retries.
fn image_pull_retry_backoff(attempt: usize) -> Duration {
    let exp = attempt.saturating_sub(1).min(5) as u32;
    let factor = 1u64 << exp;
    let base = (IMAGE_PULL_RETRY_BASE_MS * factor).min(IMAGE_PULL_RETRY_MAX_MS);
    let mut rng = rand::rng();
    let jitter = rng.random_range(0..=IMAGE_PULL_RETRY_JITTER_MS);
    Duration::from_millis(base + jitter)
}

/// Extract a stable revision timestamp to compare attachment freshness.
fn workload_revision(value: &WorkloadValue) -> Option<&str> {
    if !value.updated_at.is_empty() {
        Some(value.updated_at.as_str())
    } else if !value.created_at.is_empty() {
        Some(value.created_at.as_str())
    } else {
        None
    }
}

/// Allows a stale reconcile pass to proceed only while the workload still wants a runtime.
fn accepts_runtime_reconcile(state: &WorkloadPhase) -> bool {
    matches!(
        state,
        WorkloadPhase::Pending
            | WorkloadPhase::Pulling
            | WorkloadPhase::Creating
            | WorkloadPhase::VolumeUnavailable
            | WorkloadPhase::Running
    )
}

/// Returns one bounded metrics label for a liveness probe kind.
fn liveness_probe_kind_label(kind: WorkloadLivenessProbeKind) -> &'static str {
    match kind {
        WorkloadLivenessProbeKind::Exec => "exec",
        WorkloadLivenessProbeKind::Http => "http",
        WorkloadLivenessProbeKind::Tcp => "tcp",
    }
}

/// Returns one bounded metrics reason for a liveness probe failure message.
fn liveness_failure_reason(reason: &str) -> &'static str {
    if reason.contains("timed out") {
        "timeout"
    } else if reason.contains("disappeared") || reason.contains("not found") {
        "not_found"
    } else if reason.contains("missing") || reason.contains("no local target") {
        "unavailable"
    } else if reason.contains("status code") {
        "nonzero_exit"
    } else {
        "probe_failed"
    }
}

/// Resolves one stable runtime reference from inspect data and a previously known backend owner.
fn canonicalize_runtime_ref(
    runtime: &RuntimeInstanceRef,
    info: &RuntimeInfo,
) -> RuntimeInstanceRef {
    let handle = if info.id.is_empty() {
        runtime.handle.clone()
    } else {
        info.id.clone()
    };

    RuntimeInstanceRef::new(runtime.backend_kind.clone(), handle)
}

/// Returns the runtime reference only when inspect confirms the instance is still live.
fn live_runtime_ref(instance: &RuntimeDiscoveredInstance) -> Option<RuntimeInstanceRef> {
    let running = instance.info.state.running.unwrap_or(true);
    let pid = instance.info.state.pid.unwrap_or(1);

    (running && pid != 0).then(|| instance.runtime.clone())
}

/// Separates the result of the application from loss of its runtime process.
enum RuntimeTerminal {
    Exited { code: i32, detail: Option<String> },
    Failed(String),
}

impl RuntimeTerminal {
    /// Accepts an exit code only when inspect confirms the workload stopped.
    fn from_inspect(inspect: &RuntimeInfo) -> Option<Self> {
        let state = &inspect.state;
        let status = state.raw_status.as_deref();
        if state.running == Some(true)
            || status.is_some_and(|status| status.eq_ignore_ascii_case("restarting"))
        {
            return None;
        }

        let detail = state
            .error
            .as_deref()
            .map(str::trim)
            .filter(|value| !value.is_empty());
        if let Some(code) = state.exit_code {
            return Some(Self::Exited {
                code,
                detail: detail.map(str::to_owned),
            });
        }

        let terminal = status.is_some_and(|status| {
            status.eq_ignore_ascii_case("exited")
                || status.eq_ignore_ascii_case("dead")
                || status.eq_ignore_ascii_case("failed")
        });
        terminal.then(|| {
            Self::Failed(
                detail
                    .unwrap_or("runtime exited without an application result")
                    .to_owned(),
            )
        })
    }

    /// Treats a lost runtime as a failure for restart policy decisions.
    fn failed(&self) -> bool {
        match self {
            Self::Exited { code, .. } => *code != 0,
            Self::Failed(_) => true,
        }
    }

    /// Persists context for service crash tracking before any cleanup can remove inspect state.
    fn reason(&self) -> String {
        match self {
            Self::Exited {
                code,
                detail: Some(detail),
            } => {
                format!("instance exited with status code {code}: {detail}")
            }
            Self::Exited { code, detail: None } => {
                format!("instance exited with status code {code}")
            }
            Self::Failed(reason) => reason.clone(),
        }
    }
}

/// Parses one optional textual IP address into the deterministic probe target set.
/// Adds one parsed target to the deduplicated liveness probe target set.
fn push_liveness_target(targets: &mut BTreeSet<IpAddr>, raw: Option<&str>) {
    let Some(raw) = raw.map(str::trim).filter(|value| !value.is_empty()) else {
        return;
    };
    if let Ok(ip) = raw.parse::<IpAddr>() {
        targets.insert(ip);
    }
}

/// Renders one operator-facing list of local probe targets.
/// Renders probe targets into a stable string for diagnostics and probe errors.
fn format_liveness_targets(targets: &[IpAddr], port: u16) -> String {
    targets
        .iter()
        .map(|ip| SocketAddr::new(*ip, port).to_string())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Returns true when any resolved local target answers the TCP liveness probe.
/// Attempts the TCP liveness probe against each local task address until one succeeds.
async fn probe_liveness_tcp(targets: &[IpAddr], port: u16, timeout_budget: Duration) -> bool {
    for ip in targets {
        if probe_liveness_tcp_target(*ip, port, timeout_budget).await {
            return true;
        }
    }
    false
}

/// Returns true when any resolved local target answers the HTTP liveness probe.
/// Attempts the HTTP liveness probe against each local task address until one succeeds.
async fn probe_liveness_http(
    targets: &[IpAddr],
    port: u16,
    path: &str,
    timeout_budget: Duration,
) -> bool {
    for ip in targets {
        if probe_liveness_http_target(*ip, port, path, timeout_budget).await {
            return true;
        }
    }
    false
}

/// Probes one local TCP endpoint for liveness by attempting a connection within the timeout.
/// Performs one bounded TCP connect probe against a specific task address.
async fn probe_liveness_tcp_target(ip: IpAddr, port: u16, timeout_budget: Duration) -> bool {
    let addr = SocketAddr::new(ip, port);
    matches!(
        timeout(timeout_budget, tokio::net::TcpStream::connect(addr)).await,
        Ok(Ok(_))
    )
}

/// Probes one local HTTP endpoint for liveness by requiring a 2xx response within the timeout.
/// Performs one bounded HTTP GET probe against a specific task address and path.
async fn probe_liveness_http_target(
    ip: IpAddr,
    port: u16,
    path: &str,
    timeout_budget: Duration,
) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let addr = SocketAddr::new(ip, port);
    let path = if path.is_empty() { "/" } else { path };
    let mut stream = match timeout(timeout_budget, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(stream)) => stream,
        _ => return false,
    };

    let request = format!(
        "GET {path} HTTP/1.0\r\nHost: {}\r\n\r\n",
        http_host_literal(ip)
    );
    if timeout(timeout_budget, stream.write_all(request.as_bytes()))
        .await
        .is_err()
    {
        return false;
    }

    let mut buf = [0u8; 128];
    match timeout(timeout_budget, stream.read(&mut buf)).await {
        Ok(Ok(n)) if n > 0 => {
            let prefix = &buf[..n];
            prefix.starts_with(b"HTTP/1.1 2") || prefix.starts_with(b"HTTP/1.0 2")
        }
        _ => false,
    }
}

/// Formats an IP literal for HTTP host headers, adding brackets when the target is IPv6.
fn http_host_literal(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    }
}

/// Uses the same required features for image selection, runtime adoption, and creation
/// so every stage chooses a backend that can run the workload.
pub(super) fn runtime_requirements(spec: &WorkloadSpec) -> RuntimeSupportContract {
    if let Some(assignment) = &spec.execution_assignment {
        return assignment.contract.clone();
    }

    RuntimeSupportContract::new(
        spec.execution_platform,
        spec.isolation_mode,
        spec.isolation_profile.as_deref(),
    )
    .with_features(crate::workload::types::required_runtime_features(
        spec.pre_stop_command.as_deref(),
        spec.liveness.as_ref(),
        crate::workload::types::ExecutionFeatures {
            tty: spec.tty,
            mounts: !spec.volumes.is_empty(),
            networks: !spec.networks.is_empty(),
            secret_files: !spec.secret_files.is_empty(),
            policy: spec.sandbox_policy.is_some()
                || spec
                    .resolved_execution
                    .as_ref()
                    .is_some_and(|resolved| resolved.sandbox_policy.is_some()),
            ports: !spec.ports.is_empty(),
            gpu: spec.gpu.count > 0,
        },
    ))
}

#[cfg(test)]
mod inventory_tests {
    use super::*;

    /// Builds a running owned instance so replacement and removal indexing are checked together.
    fn instance(task_id: Uuid, handle: &str) -> RuntimeDiscoveredInstance {
        RuntimeDiscoveredInstance {
            runtime: RuntimeInstanceRef::new("mock", handle),
            info: RuntimeInfo {
                id: handle.to_string(),
                labels: HashMap::from([("mantissa.workload_id".to_string(), task_id.to_string())]),
                status: "running".to_string(),
                ..Default::default()
            },
        }
    }

    /// Removed rows must not be re-adopted, and removing an old row must preserve its replacement.
    #[test]
    fn shared_inventory_excludes_removed_instances_without_losing_replacements() {
        let task_id = Uuid::new_v4();
        let other_id = Uuid::new_v4();
        let old = instance(task_id, "old");
        let replacement = instance(task_id, "replacement");
        let other = instance(other_id, "other");
        let mut inventory =
            RuntimeInventory::from_instances(&[old.clone(), replacement.clone(), other.clone()]);

        inventory.remove(&old);
        assert_eq!(
            inventory.task_instances.get(&task_id),
            Some(&replacement.runtime)
        );
        assert!(!inventory.instance_ids.contains(&old.runtime));

        inventory.remove(&replacement);
        assert!(!inventory.task_instances.contains_key(&task_id));
        assert!(!inventory.instance_ids.contains(&replacement.runtime));
        assert_eq!(
            inventory.task_instances.get(&other_id),
            Some(&other.runtime)
        );
        assert!(inventory.instance_ids.contains(&other.runtime));
    }
}
