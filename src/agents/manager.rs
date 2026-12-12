mod reconcile;
mod snapshot;

pub(crate) use snapshot::SnapshotAccess;

use crate::agents::policy::agent_sandbox_policy;
use crate::agents::registry::AgentRegistry;
use crate::agents::types::{
    AGENT_ALLOW_NETWORK_ENV_VAR, AGENT_ALLOW_WRITE_ENV_VAR, AGENT_WORKDIR_ENV_VAR,
    AgentDeploymentPolicy, AgentRecordValue, AgentRunSpecValue, AgentSessionSpecValue,
    AgentSessionStatus, normalize_optional_text, parse_timestamp,
};
use crate::cluster::ClusterViewId;
use crate::gossip::Message;
use crate::images::reference::ManagedReference;
use crate::images::{ImageService, ImageTarget};
use crate::registry::Registry;
use crate::topology::Topology;
use crate::workload::manager::WorkloadManager;
use crate::workload::model::{
    ExecutionPlatform, IsolationMode, WorkloadEnvironmentVariable, WorkloadVolumeMount,
};
use crate::workload::network_prerequisites::{
    WorkloadNetworkPrerequisites, WorkloadNetworkRequirement,
};
use crate::workload::types::{ResolvedExecutionSpec, validate_execution_resource_request};
use anyhow::{Result, anyhow, ensure};
use async_channel::{Receiver, Sender};
use mantissa_health::{HealthMonitor, Status as HealthStatus};
use mantissa_protocol::agents::AgentInspection;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::interval;
use tracing::warn;
use uuid::Uuid;

/// Periodic reconciliation cadence for the first-class agent controller.
const AGENT_RECONCILE_TICK_SECS: u64 = 2;
/// Periodic sync covers additional peers without growing a queue of pending hints.
const MAX_AGENT_SYNC_PEERS: usize = 256;
/// Stable detail recorded when one active agent run is being cancelled by the operator.
const AGENT_RUN_CANCEL_REQUESTED_DETAIL: &str = "sandbox run cancellation requested";
/// Stable detail recorded when one active agent session is being closed by the operator.
const AGENT_SESSION_CLOSE_REQUESTED_DETAIL: &str = "agent session close requested";
/// Terminal detail recorded once one run is observed as cancelled.
const AGENT_RUN_CANCELLED_DETAIL: &str = "sandbox run cancelled";
/// Terminal detail recorded once one session is closed.
const AGENT_SESSION_CLOSED_DETAIL: &str = "agent session closed";

/// Submission result returned by the first-class agent API.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentSubmission {
    pub session_id: Uuid,
    pub run_id: Option<Uuid>,
}

/// A close also prevents further turns and retires the last successful disk.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Shutdown {
    Cancel,
    Close,
}

/// Reuse the list between Agents writes. Workloads and node health can
/// change independently, so each tick still checks all sessions on this list.
#[derive(Default)]
struct ActiveSessions {
    clock: Option<u64>,
    sessions: Vec<(Uuid, Option<Uuid>)>,
}

/// Dependencies used to construct one agent controller.
pub struct AgentControllerConfig {
    pub registry: AgentRegistry,
    pub topology: Topology,
    pub images: Arc<ImageService>,
    pub workload_manager: WorkloadManager,
    pub network_prerequisites: WorkloadNetworkPrerequisites,
    pub cluster_registry: Registry,
    pub gossip_tx: Sender<Message>,
    pub gossip_rx: Receiver<Message>,
    pub local_node_id: Uuid,
    pub health_monitor: Arc<HealthMonitor>,
}

/// Stateful controller that turns durable agent sessions into sandbox-backed runs.
#[derive(Clone)]
pub struct AgentController {
    registry: AgentRegistry,
    topology: Topology,
    images: Arc<ImageService>,
    workload_manager: WorkloadManager,
    network_prerequisites: WorkloadNetworkPrerequisites,
    cluster_registry: Registry,
    gossip_tx: Sender<Message>,
    gossip_rx: Receiver<Message>,
    local_node_id: Uuid,
    health_monitor: Arc<HealthMonitor>,
    inflight_sessions: Arc<AsyncMutex<HashSet<Uuid>>>,
}

impl AgentController {
    /// Builds one agent controller bound to the local node and shared cluster state.
    pub fn new(config: AgentControllerConfig) -> Self {
        let AgentControllerConfig {
            registry,
            topology,
            images,
            workload_manager,
            network_prerequisites,
            cluster_registry,
            gossip_tx,
            gossip_rx,
            local_node_id,
            health_monitor,
        } = config;
        Self {
            registry,
            topology,
            images,
            workload_manager,
            network_prerequisites,
            cluster_registry,
            gossip_tx,
            gossip_rx,
            local_node_id,
            health_monitor,
            inflight_sessions: Arc::new(AsyncMutex::new(HashSet::new())),
        }
    }

    /// Runs the agent controller loop, handling gossip events and periodic convergence.
    pub async fn run(&mut self) {
        let mut reconcile_tick = interval(Duration::from_secs(AGENT_RECONCILE_TICK_SECS));
        let mut active = ActiveSessions::default();

        // Coalesce duplicate hints and keep at most one sync running. Periodic
        // repair covers hints dropped when a worker falls behind.
        let mut origins = HashSet::new();
        let mut sync: Option<tokio::task::JoinHandle<()>> = None;
        loop {
            tokio::select! {
                _ = reconcile_tick.tick() => {
                    if !origins.is_empty() && sync.as_ref().is_none_or(|task| task.is_finished()) {
                        let topology = self.topology.clone();
                        let view = topology.active_cluster_view();
                        let pending = std::mem::take(&mut origins);
                        sync = Some(tokio::task::spawn_local(async move {
                            for (origin, origin_view) in pending {
                                if origin_view == view {
                                    topology.sync_agents_from(origin, view).await;
                                }
                            }
                        }));
                    }

                    if let Err(error) = self.reconcile_sessions(&mut active).await {
                        warn!(target: "agents", "failed to reconcile agent sessions: {error:#}");
                    }
                }
                message = self.gossip_rx.recv() => {
                    let Ok(message) = message else { break; };
                    if let Message::Agent { origin, view, .. } = message
                        && view == self.topology.active_cluster_view()
                        && origins.len() < MAX_AGENT_SYNC_PEERS
                    {
                        origins.insert((origin, view));
                    }
                }
            }
        }
    }

    /// Persist the template and optional first run together. Retry detection comes
    /// before image and network access so a lost reply needs no new provisioning.
    pub(super) async fn submit(
        &self,
        mut session: AgentSessionSpecValue,
        run_id: Option<Uuid>,
        keep_disk: bool,
        snapshots: Option<&SnapshotAccess>,
        digest: blake3::Hash,
        required_networks: Vec<WorkloadNetworkRequirement>,
    ) -> Result<AgentSubmission> {
        let view = self.topology.active_cluster_view();
        let session_id = session.id;
        let submission = AgentSubmission { session_id, run_id };

        ensure!(!session_id.is_nil(), "agent session ID cannot be nil");
        ensure!(
            run_id.is_none_or(|id| !id.is_nil()),
            "agent run ID cannot be nil"
        );
        ensure!(
            session.pending_input.is_some() == run_id.is_some(),
            "each input requires one run ID"
        );
        ensure!(
            run_id != Some(session_id),
            "session and run IDs must differ"
        );

        let snapshot = ManagedReference::parse(&session.execution.image)?
            .is_some_and(ManagedReference::is_snapshot_repository);
        if snapshot {
            ensure!(
                snapshots.is_some(),
                "snapshot restore requires a local admin session"
            );
        }

        if let Some(existing) = self.registry.get_session(session_id)? {
            self.check_submission_retry(&existing, digest)?;
            return Ok(submission);
        }

        let execution = &mut session.execution;
        validate_agent_execution(execution)?;

        // Admission and each run must see the same effective mount targets.
        merge_mount(&mut execution.volumes, session.workspace.mount.as_ref())?;
        merge_mount(&mut execution.volumes, session.checkpoint.mount.as_ref())?;

        if keep_disk || snapshot {
            ensure!(
                session.execution_platform == ExecutionPlatform::MicroVm
                    && session.isolation_mode == IsolationMode::Sandboxed,
                "session filesystems and snapshots require a sandboxed Firecracker microVM"
            );
            ensure!(
                session
                    .isolation_profile
                    .as_deref()
                    .is_none_or(|profile| profile == "firecracker-nono"),
                "session filesystems and snapshots require the firecracker-nono isolation profile"
            );
        }

        let policy = agent_sandbox_policy(
            &session.tools,
            session.workspace.working_directory.as_deref(),
            &execution.secret_files,
            &execution.volumes,
        );
        ensure!(
            execution
                .sandbox_policy
                .as_ref()
                .is_none_or(|explicit| *explicit == policy),
            "explicit agent policy conflicts with its declared tool permissions"
        );
        execution.sandbox_policy = Some(policy);

        self.network_prerequisites
            .ensure_required_networks("agent session submission", &required_networks)
            .await?;

        let target = if snapshot {
            ImageTarget::SandboxedAgent
        } else {
            ImageTarget::Workload(session.execution_platform)
        };

        let guard = self.workload_manager.begin_workload_submission()?;
        self.workload_manager
            .resolve_execution(execution, target)
            .await?;

        session.bound_node_id = keep_disk.then_some(self.local_node_id);

        // Later turns must run here. Verify this worker can serve the image
        // and all mounts before binding even an idle session to it.
        if keep_disk && (snapshot || !session.execution.volumes.is_empty()) {
            let request = reconcile::workload_request(&session, None);
            self.workload_manager
                .check_session_placement(request)
                .await?;
        }

        session.submission_digest = digest.as_bytes().to_vec();

        let run = run_id.map(|id| accept_run(&mut session, id));
        let written = self.registry.commit(view, None, session, None, run).await?;
        drop(guard);

        if written {
            self.changed(view);
            self.maybe_spawn_reconcile_for_session(session_id).await;
        } else {
            let existing = self.local_session(session_id)?;
            self.check_submission_retry(&existing, digest)?;
        }

        Ok(submission)
    }

    /// An existing session ID can acknowledge only the exact original submission.
    fn check_submission_retry(
        &self,
        session: &AgentSessionSpecValue,
        digest: blake3::Hash,
    ) -> Result<()> {
        self.registry.check_node_binding(session)?;
        ensure!(
            session.submission_digest == digest.as_bytes(),
            "agent session ID already in use"
        );
        Ok(())
    }

    /// Load the current session on the worker allowed to change it.
    fn local_session(&self, id: Uuid) -> Result<AgentSessionSpecValue> {
        let session = self
            .registry
            .get_session(id)?
            .ok_or_else(|| anyhow!("agent session {id} not found"))?;
        self.registry.check_node_binding(&session)?;

        Ok(session)
    }

    /// Accept a specific input once. A retry can arrive after this or even a
    /// later run has finished, so check the run before the idle version.
    pub async fn submit_input(
        &self,
        session_id: Uuid,
        run_id: Uuid,
        expected_version: u64,
        input: String,
    ) -> Result<()> {
        let view = self.topology.active_cluster_view();
        let input = normalize_optional_text(Some(input))
            .ok_or_else(|| anyhow!("agent input cannot be empty"))?;
        ensure!(!run_id.is_nil(), "agent run ID cannot be nil");
        ensure!(session_id != run_id, "session and run IDs must differ");

        let previous = self.local_session(session_id)?;
        if let Some(run) = self.registry.get_run(run_id)? {
            return check_input_retry(&run, session_id, &input);
        }

        ensure!(previous.is_idle(), "agent session is not idle");
        ensure!(
            previous.phase_version == expected_version,
            "agent session version changed"
        );

        let mut session = previous.clone();
        session.queue_input(input.clone());
        let run = accept_run(&mut session, run_id);
        if !self
            .registry
            .commit(view, Some(&previous), session, None, Some(run))
            .await?
        {
            let run = self
                .registry
                .get_run(run_id)?
                .ok_or_else(|| anyhow!("agent session changed or run ID already in use"))?;
            return check_input_retry(&run, session_id, &input);
        }

        self.changed(view);
        self.maybe_spawn_reconcile_for_session(session_id).await;
        Ok(())
    }

    /// Record intent against the observed run. Its reconciler owns stopping
    /// the workload, including one whose admission reply is still in flight.
    pub(super) async fn request_shutdown(
        &self,
        id: Uuid,
        expected_run_id: Option<Uuid>,
        intent: Shutdown,
    ) -> Result<AgentSessionSpecValue> {
        let view = self.topology.active_cluster_view();
        loop {
            let previous = self.local_session(id)?;
            ensure!(
                previous.active_run_id == expected_run_id,
                "active agent run changed"
            );
            if previous.is_terminal() || previous.status == AgentSessionStatus::Closing {
                ensure!(
                    intent == Shutdown::Close,
                    "agent session is closing or closed"
                );
                return Ok(previous);
            }

            let mut session = previous.clone();
            let run = match expected_run_id {
                Some(run_id) => Some(
                    self.registry
                        .get_run(run_id)?
                        .ok_or_else(|| anyhow!("agent run {run_id} has not arrived yet"))?,
                ),
                None => None,
            };
            let mut updated = run.clone();
            if let Some(run) = &mut updated {
                let detail = match intent {
                    Shutdown::Close => AGENT_SESSION_CLOSE_REQUESTED_DETAIL,
                    Shutdown::Cancel => AGENT_RUN_CANCEL_REQUESTED_DETAIL,
                };
                run.request_cancel(Some(detail.into()));
                if intent == Shutdown::Close {
                    session.request_close(Some(detail.into()));
                } else {
                    session.mark_cancel_requested(run.id, Some(detail.into()));
                }
            } else {
                ensure!(
                    intent == Shutdown::Close,
                    "agent session has no active run to cancel"
                );
                session.close(Some(AGENT_SESSION_CLOSED_DETAIL.into()));
            }

            if self
                .registry
                .commit(
                    view,
                    Some(&previous),
                    session.clone(),
                    run.as_ref(),
                    updated,
                )
                .await?
            {
                self.changed(view);
                self.maybe_spawn_reconcile_for_session(id).await;
                return Ok(session);
            }
        }
    }

    /// Record deletion before removing history. The controller finishes an
    /// interrupted delete on the next pass, even after a daemon restart.
    pub async fn delete_session(&self, id: Uuid) -> Result<AgentSessionSpecValue> {
        let view = self.topology.active_cluster_view();
        let previous = self.local_session(id)?;
        ensure!(previous.is_terminal(), "agent session {id} is not closed");
        ensure!(
            previous.discard_run_ids.is_empty(),
            "agent disk cleanup is still pending"
        );

        let mut session = previous.clone();
        session.delete_requested = true;
        session.advance_version();
        ensure!(
            self.registry
                .commit(view, Some(&previous), session.clone(), None, None)
                .await?,
            "agent session changed during deletion"
        );

        self.registry.delete(view, &session).await?;
        self.changed(view);
        Ok(session)
    }

    /// Lists the canonical current session value for every replicated identifier.
    pub fn list_sessions(&self) -> Result<Vec<AgentSessionSpecValue>> {
        self.registry.list_sessions()
    }

    /// Lists the canonical current run value for every replicated identifier.
    pub fn list_runs(&self, session_id: Option<Uuid>) -> Result<Vec<AgentRunSpecValue>> {
        self.registry.list_runs(session_id)
    }

    /// Peers can show replicated metadata. For a session with a private disk,
    /// read the requested run on the bound node so a stale replica cannot end a wait.
    pub(super) fn inspect_session(
        &self,
        session_id: Uuid,
        inspection: AgentInspection,
        run_id: Option<Uuid>,
    ) -> Result<(AgentSessionSpecValue, Vec<AgentRunSpecValue>)> {
        let session = self
            .registry
            .get_session(session_id)?
            .ok_or_else(|| anyhow!("agent session {session_id} not found"))?;

        if inspection == AgentInspection::History {
            let runs = self.registry.list_runs(Some(session_id))?;
            return Ok((session, runs));
        }

        if inspection == AgentInspection::Current {
            return Ok((session, Vec::new()));
        }

        self.registry.check_node_binding(&session)?;
        let mut runs = Vec::new();
        if let Some(id) = run_id.or(session.active_run_id).or(session.last_run_id)
            && let Some(run) = self.registry.get_run(id)?
            && run.session_id == session_id
        {
            runs.push(run);
        }

        Ok((session, runs))
    }

    /// A dropped hint is harmless because periodic sync compares the durable roots.
    fn changed(&self, view: ClusterViewId) {
        let _ = self.gossip_tx.try_send(Message::Agent {
            id: Uuid::new_v4(),
            origin: self.local_node_id,
            view,
        });
    }

    /// Read the clock before scanning so a concurrent write always causes a
    /// fresh scan on the next tick. Keep only identifiers between passes.
    async fn reconcile_sessions(&self, active: &mut ActiveSessions) -> Result<()> {
        let clock = self.registry.change_clock();
        if active.clock != Some(clock) {
            active.sessions = self.registry.collect_records(|record| match record {
                AgentRecordValue::Session(session) if session_needs_reconcile(session) => {
                    Some((session.id, session.bound_node_id))
                }
                _ => None,
            })?;
            active.clock = Some(clock);
        }

        self.spawn_owned_sessions(&active.sessions).await;

        Ok(())
    }

    /// Start work immediately after a local submission or shutdown request.
    async fn maybe_spawn_reconcile_for_session(&self, session_id: Uuid) {
        match self.registry.get_session(session_id) {
            Ok(Some(session)) if session_needs_reconcile(&session) => {
                self.spawn_owned_sessions(&[(session.id, session.bound_node_id)])
                    .await;
            }
            Ok(_) => {}
            Err(error) => {
                warn!(target: "agents", "failed to load session {session_id}: {error:#}");
            }
        }
    }

    /// A private disk fixes ownership. Only ordinary runs need the cluster
    /// health snapshot, which is shared by all such sessions on this pass.
    async fn spawn_owned_sessions(&self, sessions: &[(Uuid, Option<Uuid>)]) {
        let mut eligible_nodes = None;
        for &(id, bound_node_id) in sessions {
            let owner = bound_node_id.or_else(|| {
                let nodes = eligible_nodes.get_or_insert_with(|| {
                    self.collect_eligible_nodes_from_snapshot(&self.health_monitor.snapshot())
                });
                select_agent_owner(id, nodes)
            });
            if owner != Some(self.local_node_id) {
                continue;
            }

            if !self.inflight_sessions.lock().await.insert(id) {
                continue;
            }

            let controller = self.clone();
            tokio::task::spawn_local(async move {
                if let Err(error) = controller.reconcile_session(id).await {
                    warn!(target: "agents", "failed to reconcile agent session {id}: {error:#}");
                }

                controller.inflight_sessions.lock().await.remove(&id);
            });
        }
    }

    /// Builds the deterministic set of nodes eligible to own one session reconciliation loop.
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
}

/// Rejects execution settings that conflict with the durable agent-session model.
fn validate_agent_execution(execution: &ResolvedExecutionSpec) -> Result<()> {
    validate_execution_resource_request(
        "agent execution",
        execution.cpu_millis,
        execution.memory_bytes,
    )?;
    if execution.restart_policy.is_some() {
        return Err(anyhow!(
            "agent sessions do not support workload restart_policy. Submit a new input to start another run"
        ));
    }
    if execution.image.trim().is_empty() {
        return Err(anyhow!("agent execution image cannot be empty"));
    }
    Ok(())
}

/// Keep cleanup and deletion recoverable even for an idle or closed session.
fn session_needs_reconcile(session: &AgentSessionSpecValue) -> bool {
    session.active_run_id.is_some()
        || !session.discard_run_ids.is_empty()
        || session.delete_requested
}

/// Bind the accepted input to its restore source before either record becomes visible.
fn accept_run(session: &mut AgentSessionSpecValue, run_id: Uuid) -> AgentRunSpecValue {
    let prompt = session.pending_input.take();
    let mut run = AgentRunSpecValue::new(
        run_id,
        session.id,
        session.name.clone(),
        build_agent_run_execution(session, run_id, prompt.clone()),
        session.execution_platform,
        session.isolation_mode,
        session.isolation_profile.clone(),
        prompt,
    );
    run.admission_policy = session.admission_policy;
    run.deployment_policy = session.deployment_policy.clone();
    run.bound_node_id = session.bound_node_id;
    run.restore_run_id = session.saved_run_id;
    session.mark_run_queued(run_id);

    run
}

/// A reused ID must never deliver a different prompt or attach it to another session.
fn check_input_retry(run: &AgentRunSpecValue, session_id: Uuid, input: &str) -> Result<()> {
    ensure!(
        run.session_id == session_id && run.prompt.as_deref() == Some(input),
        "agent run ID already in use"
    );
    Ok(())
}

/// Returns true if the node health snapshot marks the node as down.
fn node_is_down(node_id: Uuid, health_snapshot: &HashMap<Uuid, HealthStatus>) -> bool {
    matches!(health_snapshot.get(&node_id), Some(HealthStatus::Down))
}

/// Builds the deterministic set of nodes eligible to own one durable controller loop.
fn build_eligible_nodes<I>(
    local_node_id: Uuid,
    local_schedulable: bool,
    local_down: bool,
    peer_states: I,
) -> Vec<Uuid>
where
    I: IntoIterator<Item = (Uuid, bool, bool)>,
{
    let mut nodes = BTreeSet::new();
    if local_schedulable && !local_down {
        nodes.insert(local_node_id);
    }
    for (peer_id, schedulable, down) in peer_states {
        if schedulable && !down {
            nodes.insert(peer_id);
        }
    }
    nodes.into_iter().collect()
}

/// Selects the deterministic owner for one agent session using rendezvous hashing.
fn select_agent_owner(session_id: Uuid, candidates: &[Uuid]) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = agent_owner_score(session_id, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => best = Some((*node_id, score)),
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Computes the rendezvous score used to choose one session owner.
fn agent_owner_score(session_id: Uuid, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"agent-owner");
    hasher.update(session_id.as_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Builds the execution template used for one concrete sandbox-backed agent run.
fn build_agent_run_execution(
    session: &AgentSessionSpecValue,
    run_id: Uuid,
    prompt: Option<String>,
) -> ResolvedExecutionSpec {
    let mut execution = session.execution.clone();

    // Firecracker supplies this value after it has verified the restore source.
    execution
        .env
        .retain(|entry| entry.name != "MANTISSA_AGENT_RESTORED_FROM_RUN");

    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_SESSION_ID",
        session.id.to_string(),
    );
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_RUN_ID",
        run_id.to_string(),
    );
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_ALLOWED_TOOLS",
        session.tools.allowed_tools.join(","),
    );
    append_literal_env(
        &mut execution.env,
        AGENT_ALLOW_NETWORK_ENV_VAR,
        bool_to_env(session.tools.allow_network),
    );
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_ALLOW_PTY",
        bool_to_env(session.tools.allow_pty),
    );
    append_literal_env(
        &mut execution.env,
        AGENT_ALLOW_WRITE_ENV_VAR,
        bool_to_env(session.tools.allow_write),
    );
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_CHECKPOINT_ENABLED",
        bool_to_env(session.checkpoint.enabled),
    );
    if let Some(interval_secs) = session.checkpoint.interval_secs {
        append_literal_env(
            &mut execution.env,
            "MANTISSA_AGENT_CHECKPOINT_INTERVAL_SECS",
            interval_secs.to_string(),
        );
    }
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_REQUIRE_USER_INPUT",
        bool_to_env(session.interaction.require_user_input_between_runs),
    );
    append_literal_env(
        &mut execution.env,
        "MANTISSA_AGENT_MAX_TURNS_PER_RUN",
        session.interaction.max_turns_per_run.to_string(),
    );
    if let Some(timeout_secs) = session.interaction.idle_timeout_secs {
        append_literal_env(
            &mut execution.env,
            "MANTISSA_AGENT_IDLE_TIMEOUT_SECS",
            timeout_secs.to_string(),
        );
    }
    if let Some(working_directory) = session.workspace.working_directory.as_deref() {
        append_literal_env(&mut execution.env, AGENT_WORKDIR_ENV_VAR, working_directory);
    }
    if let Some(prompt) = normalize_optional_text(prompt) {
        append_literal_env(&mut execution.env, "MANTISSA_AGENT_INPUT", prompt);
    }
    execution
}

/// Appends or overwrites one literal environment variable on the execution template.
fn append_literal_env(
    env: &mut Vec<WorkloadEnvironmentVariable>,
    name: &str,
    value: impl Into<String>,
) {
    let value = value.into();
    if let Some(entry) = env.iter_mut().find(|entry| entry.name == name) {
        entry.value = Some(value);
        entry.secret = None;
        return;
    }
    env.push(WorkloadEnvironmentVariable {
        name: name.to_string(),
        value: Some(value),
        secret: None,
    });
}

/// Keep the session template and the guest's drive list in agreement.
/// Never silently omit a conflicting workspace or checkpoint mount.
fn merge_mount(
    targets: &mut Vec<WorkloadVolumeMount>,
    mount: Option<&WorkloadVolumeMount>,
) -> Result<()> {
    let Some(mount) = mount else {
        return Ok(());
    };

    for current in targets.iter() {
        if current == mount {
            return Ok(());
        }
        ensure!(
            current.volume_id != mount.volume_id
                && current.target != mount.target
                && current.volume_name != mount.volume_name,
            "conflicting agent mount for '{}' at '{}'",
            mount.volume_name,
            mount.target
        );
    }

    targets.push(mount.clone());
    Ok(())
}

/// Normalizes one boolean into the environment-variable values used by agent sandboxes.
fn bool_to_env(value: bool) -> &'static str {
    if value { "true" } else { "false" }
}

/// Builds the deterministic workload name used for one sandbox-backed agent run.
fn build_agent_run_name(session: &AgentSessionSpecValue, run_id: Uuid) -> String {
    let prefix = session
        .name
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .take(24)
        .collect::<String>();
    format!("agent-{prefix}-{run_id}")
}

/// Returns true once a queued agent run has made no launch progress within its deadline.
fn agent_run_progress_deadline_expired(run: &AgentRunSpecValue) -> bool {
    timestamp_age_exceeds(
        &run.created_at,
        run.deployment_policy.progress_deadline_secs(),
    )
}

/// Returns true when a launched agent workload stays in startup phases past its deadline.
fn agent_workload_health_deadline_expired(
    workload: &crate::workload::model::WorkloadSpec,
    policy: &AgentDeploymentPolicy,
) -> bool {
    timestamp_age_exceeds(&workload.created_at, policy.healthy_deadline_secs())
}

/// Compares an RFC3339 timestamp against a second-based deadline using wall-clock UTC.
fn timestamp_age_exceeds(timestamp: &str, deadline_secs: u32) -> bool {
    let Some(anchor) = parse_timestamp(timestamp) else {
        return false;
    };
    chrono::Utc::now().signed_duration_since(anchor)
        >= chrono::Duration::seconds(i64::from(deadline_secs.max(1)))
}

/// Computes the stable admission group id for one durable agent run workload.
fn compute_agent_run_admission_group_id(session_id: Uuid, run_id: Uuid) -> Uuid {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"mantissa-agent-admission-group-v1");
    hasher.update(session_id.as_bytes());
    hasher.update(run_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    Uuid::from_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};

    fn test_execution() -> ResolvedExecutionSpec {
        ResolvedExecutionSpec {
            resolved_execution: None,
            sandbox_policy: None,
            image: "ghcr.io/demo/agent:latest".to_string(),
            command: Vec::new(),
            tty: false,
            cpu_millis: 500,
            memory_bytes: 512 * 1_024 * 1_024,
            gpu_count: 0,
            restart_policy: None,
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
        }
    }

    /// The session can repeat a workspace in its execution settings, but
    /// a conflicting mount must never silently change where the guest writes.
    #[test]
    fn merge_mount_requires_an_exact_match() {
        let workspace = WorkloadVolumeMount {
            volume_id: Uuid::new_v4(),
            volume_name: "repo".into(),
            target: "/workspace".into(),
            read_only: true,
        };
        let mut mounts = vec![workspace.clone()];
        merge_mount(&mut mounts, Some(&workspace)).expect("same mount");

        let mut writable = workspace.clone();
        writable.read_only = false;
        assert!(merge_mount(&mut mounts, Some(&writable)).is_err());

        let mut replacement = workspace.clone();
        replacement.volume_id = Uuid::new_v4();
        assert!(merge_mount(&mut mounts, Some(&replacement)).is_err());
        assert_eq!(mounts, [workspace]);
    }

    /// Rejects agent sessions that would run without scheduler and runtime bounds.
    #[test]
    fn validate_agent_execution_rejects_missing_resource_request() {
        let mut execution = test_execution();
        execution.cpu_millis = 0;
        execution.memory_bytes = 0;

        let error = validate_agent_execution(&execution)
            .expect_err("missing resource request must fail validation");

        assert!(
            error.to_string().contains("cpu_millis and memory_bytes"),
            "unexpected error: {error:#}"
        );
    }

    /// Queued agent runs expire when they do not reach workload launch in time.
    #[test]
    fn agent_run_progress_deadline_expires_queued_run() {
        let mut run = AgentRunSpecValue::new(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "demo-agent",
            test_execution(),
            ExecutionPlatform::Oci,
            IsolationMode::Sandboxed,
            None,
            Some("hello".to_string()),
        );
        run.deployment_policy.progress_deadline_secs = 1;
        run.created_at = (chrono::Utc::now() - chrono::Duration::seconds(2)).to_rfc3339();

        assert!(agent_run_progress_deadline_expired(&run));

        run.created_at = chrono::Utc::now().to_rfc3339();

        assert!(!agent_run_progress_deadline_expired(&run));
    }
}
