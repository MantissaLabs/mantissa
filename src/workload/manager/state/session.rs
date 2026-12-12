use super::{RuntimeTerminal, WorkloadManager, live_runtime_ref};
use crate::images::ImageOwner;
use crate::scheduler::SlotState;
use crate::workload::model::{WorkloadEvent, WorkloadPhase, WorkloadSpec};
use anyhow::{Context, Result, ensure};
use chrono::Utc;

impl WorkloadManager {
    /// A crash between guest start and publishing Running leaves a Creating
    /// workload. Inspect that launch instead of sending its prompt a second time.
    pub(super) async fn reconcile_session_vm(&self, spec: &mut WorkloadSpec) -> Result<()> {
        let agent = spec.agent_vm().context("missing agent VM owner")?;
        ensure!(agent.run_id == spec.id, "agent VM belongs to another run");
        if let Some(worker) = agent.bound_node_id {
            ensure!(
                worker == self.local_node_id,
                "session bound to another worker"
            );
        }

        let owner = ImageOwner {
            workload_id: spec.id,
            task_epoch: spec.task_epoch,
            launch_attempt: spec.launch_attempt,
        };

        let Some(instance) = self.inspect_runtime_for_task(spec).await? else {
            // VM removal and slot release can be interrupted independently.
            // A retained disk is durable proof of a successful, flushed exit.
            let retained = agent.bound_node_id.is_some()
                && self
                    .runtime
                    .images
                    .retained_session_disk(agent.session_id, owner)
                    .await?;
            let result = if retained {
                RuntimeTerminal::Exited {
                    code: 0,
                    detail: None,
                }
            } else {
                RuntimeTerminal::Failed("agent VM disappeared before a confirmed exit".into())
            };

            return self.finish_session_vm(spec, result).await;
        };
        ensure!(
            instance.info.config.image_owner == Some(owner),
            "session VM launch identity changed"
        );

        if let Some(runtime) = live_runtime_ref(&instance) {
            self.local_state
                .local_instances
                .lock()
                .await
                .insert(spec.id, runtime.clone());
            if spec.state == WorkloadPhase::Creating {
                return self
                    .publish_session_phase(spec, WorkloadPhase::Running, None)
                    .await;
            }

            self.reconcile_liveness_probe(spec, &runtime).await?;
            return Ok(());
        }

        if let Some(result) = RuntimeTerminal::from_inspect(&instance.info) {
            return self.finish_session_vm(spec, result).await;
        }

        // Inspection completes any pending filesystem flush before returning.
        // Without a live process or terminal result we cannot replay the prompt.
        let failure = RuntimeTerminal::Failed("interrupted agent launch".into());
        self.finish_session_vm(spec, failure).await
    }

    /// Keep the workload and its slot claims intact on every teardown error.
    /// The agent controller can start hashing only after this publication.
    pub(super) async fn finish_session_vm(
        &self,
        spec: &WorkloadSpec,
        result: RuntimeTerminal,
    ) -> Result<()> {
        let Some(_stop_guard) = self.try_begin_stop(spec.id).await else {
            return Ok(());
        };

        self.stop_local_task_resources(spec, false).await?;
        self.release_session_slots(spec).await?;

        let (phase, reason) = match result {
            RuntimeTerminal::Exited { code, detail } => (WorkloadPhase::Exited(code), detail),
            RuntimeTerminal::Failed(reason) => (WorkloadPhase::Failed, Some(reason)),
        };
        self.publish_session_phase(spec, phase, reason).await
    }

    /// Releasing the slots may have succeeded before a crash. Free only
    /// reservations that still belong to this task at the same scheduler version.
    pub(super) async fn release_session_slots(&self, spec: &WorkloadSpec) -> Result<()> {
        let snapshot = self
            .core
            .scheduler
            .snapshot()
            .await?
            .context("scheduler snapshot unavailable during agent teardown")?;
        let mut slots = Vec::new();
        for slot in &snapshot.slots {
            match &slot.state {
                SlotState::Reserved(owner) if owner.task_id == Some(spec.id) => {
                    ensure!(
                        owner.owner == self.local_node_id,
                        "agent reservation owner changed"
                    );
                    slots.push(slot.slot_id);
                }
                SlotState::Leased(lease) if lease.task_id == spec.id => {
                    anyhow::bail!("agent reservation is still leased");
                }
                _ => {}
            }
        }

        if !slots.is_empty() {
            self.core
                .scheduler
                .free_slots(snapshot.version, slots)
                .await?;
        }

        Ok(())
    }

    /// A stop or reassignment that raced VM inspection must win over the
    /// result of the old launch, even if teardown has already finished.
    async fn publish_session_phase(
        &self,
        spec: &WorkloadSpec,
        phase: WorkloadPhase,
        reason: Option<String>,
    ) -> Result<()> {
        let mut next = spec.clone();
        if phase != WorkloadPhase::Running {
            next.slot_id = None;
            next.slot_ids.clear();
            next.last_terminal_observed_launch = Some(spec.launch_attempt);
        }

        next.state = phase;
        next.phase_reason = reason;
        next.phase_progress = None;
        next.phase_version = next.phase_version.saturating_add(1);
        next.updated_at = Utc::now().to_rfc3339();
        if self.persist_launch_update(spec, &next).await? {
            self.enqueue_gossip(WorkloadEvent::UpsertSpec(Box::new(next)))
                .await?;
        }

        Ok(())
    }
}
