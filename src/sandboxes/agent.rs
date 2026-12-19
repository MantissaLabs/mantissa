//! Preserve the agent controller's launch identity across admission and recovery.

use super::SandboxManager;
use crate::agents::types::{AgentRunSpecValue, AgentSessionSpecValue};
use crate::images::ImageTarget;
use crate::workload::manager::WorkloadStartRequest;
use crate::workload::model::{WorkloadAgentRunMetadata, WorkloadOwner, WorkloadSpec};
use anyhow::Result;
use tokio_util::task::task_tracker::TaskTrackerToken;
use uuid::Uuid;

impl SandboxManager {
    /// Pin the image before saving the session. A session with a private disk
    /// must also be eligible to run on its bound worker before accepting input.
    pub(crate) async fn prepare_session(
        &self,
        session: &mut AgentSessionSpecValue,
        target: ImageTarget,
    ) -> Result<TaskTrackerToken> {
        let guard = self.workloads.begin_workload_submission()?;
        self.workloads
            .resolve_execution(&mut session.execution, target)
            .await?;

        if session.bound_node_id.is_some() {
            self.workloads
                .check_session_placement(agent_request(session, None))
                .await?;
        }

        Ok(guard)
    }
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

/// Placement can check the template before the session has its first input.
/// Only an accepted run has a prompt, workload ID and disk owner.
pub(crate) fn agent_request(
    session: &AgentSessionSpecValue,
    run: Option<&AgentRunSpecValue>,
) -> WorkloadStartRequest {
    let owner = run.map(|run| {
        WorkloadOwner::AgentRun(WorkloadAgentRunMetadata {
            session_id: session.id,
            session_name: session.name.clone(),
            run_id: run.id,
            bound_node_id: run.bound_node_id,
            restore_run_id: run.restore_run_id,
        })
    });

    WorkloadStartRequest {
        name: run.map_or_else(
            || session.name.clone(),
            |run| build_agent_run_name(session, run.id),
        ),
        execution: run.map_or(&session.execution, |run| &run.execution).clone(),
        execution_platform: session.execution_platform,
        isolation_mode: session.isolation_mode,
        isolation_profile: session.isolation_profile.clone(),
        gpu_device_ids: Vec::new(),
        id: run.map(|run| run.id),
        slot_ids: Vec::new(),
        owner,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: session.bound_node_id,
    }
}

/// Never adopt another session's workload or change the launch being verified.
pub(crate) fn matches_run(spec: &WorkloadSpec, run: &AgentRunSpecValue) -> bool {
    let Some(owner) = spec.agent_run_owner() else {
        return false;
    };

    if spec.id != run.id || owner.run_id != run.id || owner.session_id != run.session_id {
        return false;
    }
    if owner.bound_node_id != run.bound_node_id || owner.restore_run_id != run.restore_run_id {
        return false;
    }

    if run
        .bound_node_id
        .is_some_and(|node_id| node_id != spec.node_id)
    {
        return false;
    }

    if run.workload_id.is_none() {
        return true;
    }
    if spec.task_epoch != run.task_epoch {
        return false;
    }

    // A remote reservation starts at zero. Pulling on the selected worker
    // creates its first launch. A bound session always starts locally.
    spec.launch_attempt == run.launch_attempt
        || (run.bound_node_id.is_none() && run.launch_attempt == 0 && spec.launch_attempt == 1)
}
