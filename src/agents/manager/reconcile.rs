use super::{
    AGENT_RUN_CANCELLED_DETAIL, AGENT_SESSION_CLOSED_DETAIL, AgentController,
    agent_run_progress_deadline_expired, agent_workload_health_deadline_expired,
    build_agent_run_name, compute_agent_run_admission_group_id,
};
use crate::agents::types::{
    AgentEventKind, AgentRunSpecValue, AgentRunStatus, AgentSessionSpecValue, AgentSessionStatus,
};
use crate::cluster::ClusterViewId;
use crate::images::{ImageError, ImageOwner};
use crate::workload::manager::{WorkloadStartRequest, workload_start_error_is_retryable};
use crate::workload::model::{
    WorkloadAgentRunMetadata, WorkloadOwner, WorkloadPhase, WorkloadSpec,
};
use anyhow::{Result, ensure};
use uuid::Uuid;

/// The controller observes a workload before changing either agent record.
/// Only a verified private disk can produce Success for a session filesystem.
enum Progress {
    Waiting(String),
    Bound(ImageOwner),
    Running,
    Saving,
    Success,
    Failed(Option<i32>, String),
    Cancelled,
}

impl AgentController {
    /// Recover from the current records, including after a lost admission reply.
    /// A remote batch may still be arriving in separate MST ranges.
    pub(super) async fn reconcile_session(&self, id: Uuid) -> Result<()> {
        let view = self.topology.active_cluster_view();
        let session = self.local_session(id)?;
        if session.delete_requested {
            self.registry.delete(view, &session).await?;
            self.changed(view);
            return Ok(());
        }

        let session = if session.discard_run_ids.is_empty() {
            session
        } else {
            self.discard_retired_disks(view, &session).await?;
            self.local_session(id)?
        };

        let Some(run_id) = session.active_run_id else {
            return Ok(());
        };
        let Some(run) = self.registry.get_run(run_id)? else {
            return Ok(());
        };
        if run.session_id != id
            || run.bound_node_id != session.bound_node_id
            || run.restore_run_id != session.saved_run_id
            || run.is_terminal()
        {
            return Ok(());
        }

        let progress = match self.workload_manager.try_inspect_workload(run_id).await? {
            Some(spec) if !matches_run(&spec, &run) => Some(Progress::Failed(
                None,
                "workload belongs to another launch".into(),
            )),

            // Recover a lost reply before acting on a shutdown request. Cleanup
            // still needs the launch identity once stop has removed the workload.
            Some(spec)
                if run.workload_id.is_none() || run.launch_attempt != spec.launch_attempt =>
            {
                Some(bound(&spec))
            }
            Some(spec) => self.observe_workload(&run, &spec).await?,
            None if self.workload_manager.agent_workload_removed(run_id).await? => {
                if run.cancel_requested {
                    Some(Progress::Cancelled)
                } else {
                    Some(Progress::Failed(None, "agent workload was removed".into()))
                }
            }
            None if run.workload_id.is_some() => None,
            None if run.cancel_requested => Some(Progress::Cancelled),
            None if run.status == AgentRunStatus::Pending => {
                self.admit(view, &session, &run).await?
            }
            None => None,
        };

        let Some(progress) = progress else {
            return Ok(());
        };

        // Shutdown and verification can finish during a split. Leave the
        // active run for the next pass to reread after commit or abort.
        if !self.topology.view_accepts_writes(view)? {
            return Ok(());
        }

        let mut next = session.clone();
        let mut updated = run.clone();

        apply_progress(&mut next, &mut updated, progress);
        if self
            .registry
            .commit(view, Some(&session), next, Some(&run), Some(updated))
            .await?
        {
            self.changed(view);
        }

        // If another transition won, the next pass reads both records again.
        Ok(())
    }

    /// Retire only disks named by a committed transition. A missing run or
    /// a busy reader leaves the request in place for the next controller pass.
    async fn discard_retired_disks(
        &self,
        view: ClusterViewId,
        session: &AgentSessionSpecValue,
    ) -> Result<()> {
        let mut next = session.clone();
        next.discard_run_ids.clear();
        for &id in &session.discard_run_ids {
            ensure!(
                Some(id) != session.saved_run_id && Some(id) != session.active_run_id,
                "cannot discard an active or saved agent disk"
            );
            let Some(run) = self.registry.get_run(id)? else {
                next.discard_run_ids.push(id);
                continue;
            };
            ensure!(
                run.is_terminal()
                    && run.session_id == session.id
                    && run.bound_node_id == session.bound_node_id,
                "agent disk owner changed"
            );

            // A startup deadline can fail the run while the workload manager
            // is still stopping the VM. Keep cleanup pending until it has exited.
            if run.status == AgentRunStatus::Failed
                && let Some(spec) = self.workload_manager.try_inspect_workload(id).await?
                && !matches!(
                    spec.state,
                    WorkloadPhase::Stopped | WorkloadPhase::Failed | WorkloadPhase::Exited(_)
                )
            {
                next.discard_run_ids.push(id);
                continue;
            }

            if let Err(error) = self
                .images
                .discard_session_disk(session.id, run.image_owner())
                .await
            {
                tracing::warn!(target: "agents", run = %id, "retrying agent disk removal: {error}");
                next.discard_run_ids.push(id);
            }
        }

        if next.discard_run_ids.len() != session.discard_run_ids.len() {
            next.advance_version();
            if self
                .registry
                .commit(view, Some(session), next, None, None)
                .await?
            {
                self.changed(view);
            }
        }

        Ok(())
    }

    /// Admit a pending run through normal reservations. Its fixed ID allows
    /// the next pass to find an existing workload even if the reply was lost.
    async fn admit(
        &self,
        view: ClusterViewId,
        session: &AgentSessionSpecValue,
        run: &AgentRunSpecValue,
    ) -> Result<Option<Progress>> {
        if agent_run_progress_deadline_expired(run) {
            return Ok(Some(Progress::Failed(
                None,
                format!(
                    "sandbox run exceeded {}s deployment progress deadline before workload start",
                    run.deployment_policy.progress_deadline_secs()
                ),
            )));
        }

        let request = workload_request(session, Some(run));
        if let Some(detail) = self
            .network_prerequisites
            .admission_readiness_detail(std::slice::from_ref(&request))?
        {
            return Ok(waiting(run, detail));
        }

        if !self.topology.view_accepts_writes(view)? {
            return Ok(None);
        }

        if self.registry.get_run(run.id)?.as_ref() != Some(run) {
            return Ok(None);
        }

        let group = compute_agent_run_admission_group_id(session.id, run.id);
        let result = self
            .workload_manager
            .start_accepted_workloads_with_admission_policy(
                run.admission_policy,
                group,
                vec![request],
            )
            .await;

        let error = match result {
            Ok(specs) => {
                let spec = specs
                    .first()
                    .ok_or_else(|| anyhow::anyhow!("agent admission returned no workload"))?;
                ensure!(
                    matches_run(spec, run),
                    "agent admission returned an unrelated workload"
                );
                return Ok(Some(bound(spec)));
            }
            Err(error) => error,
        };

        // A transport failure can hide a successful admission. Let the next
        // pass adopt the recorded workload before considering another start.
        if self
            .workload_manager
            .try_inspect_workload(run.id)
            .await?
            .is_some()
        {
            return Ok(None);
        }
        if workload_start_error_is_retryable(&error) {
            return Ok(waiting(
                run,
                format!("waiting for sandbox placement: {error}"),
            ));
        }

        Ok(Some(Progress::Failed(
            None,
            format!("sandbox launch failed: {error:#}"),
        )))
    }

    /// Observe the exact workload before acting on a shutdown request or exit.
    async fn observe_workload(
        &self,
        run: &AgentRunSpecValue,
        spec: &WorkloadSpec,
    ) -> Result<Option<Progress>> {
        if run.cancel_requested {
            match spec.state {
                WorkloadPhase::Stopped | WorkloadPhase::Failed | WorkloadPhase::Exited(_) => {
                    return Ok(Some(Progress::Cancelled));
                }
                WorkloadPhase::Stopping => {}
                _ => {
                    self.workload_manager.request_workload_stop(run.id).await?;
                }
            }

            return Ok(None);
        }

        let progress = match spec.state {
            WorkloadPhase::Pending
            | WorkloadPhase::Pulling
            | WorkloadPhase::Creating
            | WorkloadPhase::VolumeUnavailable => {
                if agent_workload_health_deadline_expired(spec, &run.deployment_policy) {
                    self.workload_manager.request_workload_stop(run.id).await?;
                    return Ok(Some(Progress::Failed(
                        None,
                        format!(
                            "sandbox workload exceeded {}s healthy deadline while in {:?}",
                            run.deployment_policy.healthy_deadline_secs(),
                            spec.state
                        ),
                    )));
                }

                None
            }
            WorkloadPhase::Running | WorkloadPhase::Paused => {
                (run.status != AgentRunStatus::Running).then_some(Progress::Running)
            }
            WorkloadPhase::Exited(0) if run.bound_node_id.is_some() => self.save(run, spec).await?,
            WorkloadPhase::Exited(0) => Some(Progress::Success),
            WorkloadPhase::Exited(code) => Some(Progress::Failed(
                Some(code),
                format!("sandbox task exited with status code {code}"),
            )),
            WorkloadPhase::Stopping => None,
            WorkloadPhase::Stopped | WorkloadPhase::Failed | WorkloadPhase::Unknown => {
                Some(Progress::Failed(
                    None,
                    spec.phase_reason
                        .clone()
                        .unwrap_or_else(|| format!("sandbox task entered {:?}", spec.state)),
                ))
            }
        };

        Ok(progress)
    }

    /// Hash after VM and slot release. A concurrent cancel or close changes
    /// the checked records, invalidating the result before publication.
    async fn save(&self, run: &AgentRunSpecValue, spec: &WorkloadSpec) -> Result<Option<Progress>> {
        if !released(spec) {
            return Ok(None);
        }
        if run.status != AgentRunStatus::Saving {
            return Ok(Some(Progress::Saving));
        }

        let verification = self
            .images
            .verify_session_disk(run.session_id, run.image_owner())
            .await;
        let Some(current) = self.workload_manager.try_inspect_workload(run.id).await? else {
            return Ok(None);
        };
        if !matches_run(&current, run) || !released(&current) {
            return Ok(None);
        }

        match verification {
            Ok(()) => Ok(Some(Progress::Success)),
            Err(ImageError::Capacity(_)) => Ok(None),
            Err(error) => Ok(Some(Progress::Failed(
                Some(0),
                format!("agent filesystem unavailable: {error}"),
            ))),
        }
    }
}

/// Persist the admitted launch identity before following the workload lifecycle.
fn bound(spec: &WorkloadSpec) -> Progress {
    Progress::Bound(ImageOwner {
        workload_id: spec.id,
        task_epoch: spec.task_epoch,
        launch_attempt: spec.launch_attempt,
    })
}

/// Avoid writing and gossiping the same placement diagnostic every tick.
fn waiting(run: &AgentRunSpecValue, detail: String) -> Option<Progress> {
    (run.status_detail.as_deref() != Some(&detail)).then_some(Progress::Waiting(detail))
}

/// Placement can check the template before the session has its first input.
/// Only an accepted run has a prompt, workload ID and disk owner.
pub(super) fn workload_request(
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
fn matches_run(spec: &WorkloadSpec, run: &AgentRunSpecValue) -> bool {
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

/// A successful exit cannot publish a disk while the workload still owns slots.
fn released(spec: &WorkloadSpec) -> bool {
    spec.state == WorkloadPhase::Exited(0) && spec.slot_ids.is_empty() && spec.slot_id.is_none()
}

/// Prepare both records for one checked write. Only success replaces the
/// saved disk, and cleanup becomes eligible only after this write commits.
fn apply_progress(
    session: &mut AgentSessionSpecValue,
    run: &mut AgentRunSpecValue,
    progress: Progress,
) {
    match progress {
        Progress::Waiting(detail) => {
            run.mark_pending_detail(Some(detail));
            session.advance_version();
        }
        Progress::Bound(owner) => {
            run.task_epoch = owner.task_epoch;
            run.launch_attempt = owner.launch_attempt;
            run.bind_workload(owner.workload_id, Some("sandbox workload scheduled".into()));
            session.advance_version();
        }
        Progress::Running => {
            run.mark_running(run.id, Some("sandbox workload running".into()));
            session.mark_run_running(run.id, run.status_detail.clone());
        }
        Progress::Saving => {
            run.mark_saving();
            session.status_detail = run.status_detail.clone();
            session.advance_version();
        }
        Progress::Success => {
            if run.bound_node_id.is_some() {
                if let Some(previous) = session.saved_run_id.replace(run.id) {
                    session.discard_run_ids.push(previous);
                }
                session.push_event(AgentEventKind::CheckpointSaved, Some(run.id), None, None);
            }

            run.mark_succeeded(Some(0), None);
            session.mark_waiting_input(run.id, None);
        }
        Progress::Failed(code, detail) => {
            run.mark_failed(code, Some(detail.clone()));
            session.mark_failed(run.id, Some(detail));
        }
        Progress::Cancelled => {
            run.mark_cancelled(None, Some(AGENT_RUN_CANCELLED_DETAIL.into()));
            if session.status == AgentSessionStatus::Closing {
                session.mark_cancelled_closed(run.id, Some(AGENT_SESSION_CLOSED_DETAIL.into()));
            } else {
                session.mark_cancelled_waiting_input(run.id, run.status_detail.clone());
            }
        }
    }

    if run.bound_node_id.is_some()
        && run.workload_id.is_some()
        && matches!(
            run.status,
            AgentRunStatus::Failed | AgentRunStatus::Cancelled
        )
    {
        session.discard_run_ids.push(run.id);
    }
}
