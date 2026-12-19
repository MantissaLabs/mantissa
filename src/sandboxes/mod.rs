//! One workload owns the resources for a standalone sandbox or an agent run.

pub(crate) mod agent;
mod service;
mod standalone;
pub(crate) use service::SandboxesRpc;

use crate::workload::manager::{WorkloadManager, WorkloadStartRequest};
use crate::workload::model::WorkloadSpec;
use crate::workload::types::WorkloadAdmissionPolicy;
use anyhow::{Context, Result, ensure};
use uuid::Uuid;

#[derive(Clone)]
pub(crate) struct SandboxManager {
    workloads: WorkloadManager,
}

impl SandboxManager {
    /// Share the worker's existing scheduler, image store and runtime handles.
    pub(crate) fn new(workloads: WorkloadManager) -> Self {
        Self { workloads }
    }

    /// Admit a single sandbox and verify the returned assignment before handing
    /// the controller a workload it could later stop or save.
    pub(crate) async fn launch(
        &self,
        request: WorkloadStartRequest,
        policy: WorkloadAdmissionPolicy,
        group: Uuid,
    ) -> Result<WorkloadSpec> {
        let id = request
            .id
            .context("sandbox launch requires a workload ID")?;
        let owner = request.owner.clone().context("missing sandbox owner")?;
        let target = request.target_node;

        let mut specs = self
            .workloads
            .start_accepted_workloads_with_admission_policy(policy, group, vec![request])
            .await?;
        let spec = specs
            .pop()
            .context("sandbox admission returned no workload")?;

        ensure!(
            spec.id == id && spec.owner.as_ref() == Some(&owner),
            "sandbox admission returned an unrelated workload"
        );
        ensure!(
            target.is_none_or(|node| spec.node_id == node),
            "sandbox admission changed the bound worker"
        );

        Ok(spec)
    }

    /// Read the workload independently of controller state after a lost reply.
    pub(crate) async fn inspect(&self, id: Uuid) -> Result<Option<WorkloadSpec>> {
        self.workloads.try_inspect_workload(id).await
    }

    /// A removed workload must never be relaunched on a submission retry.
    pub(crate) async fn removed(&self, id: Uuid) -> Result<bool> {
        self.workloads.workload_removed(id).await
    }

    /// Stop only the launch that the caller observed.
    pub(crate) async fn stop(&self, expected: &WorkloadSpec) -> Result<()> {
        self.workloads.request_exact_stop(expected).await
    }
}
