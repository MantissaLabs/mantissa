use anyhow::{Context, Result};
use chrono::Utc;
use mantissa_store::uuid_key::UuidKey;
use uuid::Uuid;

use crate::store::local::runtime::WorkloadRestart;
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::workload::model::{WorkloadSpec, WorkloadStoreValue, select_best_workload_value};
use crate::workload::types::WorkloadRestartPolicyKind;

use super::{WorkloadManager, spec_to_value, unix_ms};

const FIRST_RETRY_DELAY_MS: u64 = 250;
const MAX_RETRY_DELAY_MS: u64 = 30_000;

impl WorkloadManager {
    /// Finds the locally authorized retry for this exact workload launch and assignment.
    pub(super) fn restart_for_launch(
        &self,
        task: Uuid,
        task_epoch: u64,
        attempt: u64,
    ) -> Result<Option<WorkloadRestart>> {
        let retry = WorkloadRestart::load(&self.runtime.database, task)?;

        Ok(retry.filter(|retry| {
            retry.task_epoch == task_epoch && retry.previous_attempt.checked_add(1) == Some(attempt)
        }))
    }

    /// Charges each application exit once even if the daemon restarts before publishing Pending.
    pub(super) fn schedule_restart(
        &self,
        spec: &WorkloadSpec,
        failed: bool,
    ) -> Result<Option<WorkloadRestart>> {
        let Some(policy) = &spec.restart_policy else {
            return Ok(None);
        };
        let limit = match policy.name {
            WorkloadRestartPolicyKind::Always | WorkloadRestartPolicyKind::UnlessStopped => None,
            WorkloadRestartPolicyKind::OnFailure if failed => policy
                .max_retry_count
                .and_then(|count| u32::try_from(count).ok())
                .filter(|count| *count > 0),
            _ => return Ok(None),
        };

        let history = WorkloadRestart::load(&self.runtime.database, spec.id)?
            .filter(|retry| retry.task_epoch == spec.task_epoch);
        if let Some(retry) = history {
            if retry.previous_attempt == spec.launch_attempt {
                return Ok(Some(retry));
            }
            anyhow::ensure!(
                retry.previous_attempt < spec.launch_attempt,
                "workload restart already advanced past attempt {}",
                spec.launch_attempt
            );
        }

        let retries = history.map_or(0, |retry| retry.retries);
        if limit.is_some_and(|limit| retries >= limit) {
            return Ok(None);
        }

        let delay = (FIRST_RETRY_DELAY_MS << retries.min(7)).min(MAX_RETRY_DELAY_MS);
        let retry = WorkloadRestart {
            task_epoch: spec.task_epoch,
            previous_attempt: spec.launch_attempt,
            retries: retries.saturating_add(1),
            ready_at_ms: unix_ms(Utc::now()).saturating_add(delay),
        };
        retry.save(&self.runtime.database, spec.id)?;

        Ok(Some(retry))
    }

    /// Records an observation or a retry only while the inspected launch still owns the workload.
    pub(super) async fn persist_launch_update(
        &self,
        current: &WorkloadSpec,
        next: &WorkloadSpec,
    ) -> Result<bool> {
        let value = WorkloadStoreValue::from(spec_to_value(next));
        let view = self.core.registry.cluster_view().active_view();

        self.core
            .store
            .update_value_checked(
                &UuidKey::from(current.id),
                |snapshot| {
                    let latest =
                        snapshot.and_then(|rows| select_best_workload_value(rows.as_slice()))?;
                    let same_launch = latest.task_epoch == current.task_epoch
                        && latest.node_id == current.node_id
                        && latest.launch_attempt == current.launch_attempt
                        && latest.phase_version == current.phase_version
                        && latest.state == current.state
                        && latest.owner == current.owner;

                    same_launch.then_some(value)
                },
                |tx| {
                    if current.session_agent().is_some() {
                        return ClusterViewStore::require_write_view(tx, view);
                    }

                    Ok(())
                },
            )
            .await
            .map_err(anyhow::Error::from)
            .context("persist inspected workload state")
    }
}
