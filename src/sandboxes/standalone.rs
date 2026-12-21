//! Standalone callers select an image and resources. The daemon owns the
//! launch command, sandbox policy and deadline for every process.

use super::SandboxManager;
use crate::store::local::sandboxes::{self as receipts, Claim};
use crate::workload::manager::WorkloadStartRequest;
use crate::workload::model::{ExecutionPlatform, IsolationMode, WorkloadOwner};
use crate::workload::types::ResolvedExecutionSpec;
use mantissa_client::gpu::GpuRequest;
use mantissa_client::sandboxes::{Code, SandboxError};
use mantissa_protocol::sandboxes_capnp::create_request;
use mantissa_sandbox_policy::{
    HOLD, MANTISSA_SANDBOX_HELPER_PATH, RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode,
    RuntimeSandboxPathRule, RuntimeSandboxPolicy,
};
use uuid::Uuid;

pub(super) struct Submission {
    pub request_id: Uuid,
    platform: ExecutionPlatform,
    image: String,
    cpu_millis: u64,
    memory_bytes: u64,
    gpu: GpuRequest,
    timeout_secs: u32,
}

/// Preserve the reason for rejection across the client and HTTP boundaries.
pub(super) fn failure(code: Code, message: impl ToString) -> SandboxError {
    SandboxError {
        code,
        message: message.to_string(),
    }
}

impl Submission {
    /// Validate the workspace and its resource requirements before claiming a retry key.
    pub(super) fn read(request: create_request::Reader<'_>) -> anyhow::Result<Self> {
        let request_id = Uuid::from_slice(request.get_request_id()?)?;
        anyhow::ensure!(!request_id.is_nil(), "request_id must be a nonzero UUID");

        let platform = match request.get_execution_platform()?.to_str()? {
            "oci" => ExecutionPlatform::Oci,
            "microvm" => ExecutionPlatform::MicroVm,
            _ => anyhow::bail!("execution_platform must be oci or microvm"),
        };
        let image = request.get_image()?.to_str()?.trim();
        anyhow::ensure!(!image.is_empty(), "image must not be empty");

        let resources = request.get_resources()?;
        let cpu_millis = resources.get_cpu_millis();
        let memory_bytes = resources
            .get_memory_mb()
            .checked_mul(1024 * 1024)
            .ok_or_else(|| anyhow::anyhow!("memory_mb is too large"))?;
        crate::workload::types::validate_execution_resource_request(
            "sandbox",
            cpu_millis,
            memory_bytes,
        )?;

        let gpu = GpuRequest::read(resources.get_gpu()?)?;
        anyhow::ensure!(
            !resources.has_gpu() || !gpu.is_empty(),
            "gpu.count must be positive"
        );

        let timeout_secs = request.get_timeout_secs();
        anyhow::ensure!(timeout_secs > 0, "timeout_secs must be positive");

        Ok(Self {
            request_id,
            platform,
            image: image.into(),
            cpu_millis,
            memory_bytes,
            gpu,
            timeout_secs,
        })
    }

    /// Match retries against the normalized options that determine the workspace.
    pub(super) fn claim(&self, manager: &SandboxManager) -> Result<Claim, SandboxError> {
        let mut digest = blake3::Hasher::new();

        // A GPU object starts with '{', distinct from either platform name.
        // CPU-only requests keep their original receipts across daemon upgrades.
        if !self.gpu.is_empty() {
            serde_json::to_writer(&mut digest, &self.gpu)
                .map_err(|error| failure(Code::Internal, error))?;
        }

        digest.update(self.platform.as_str().as_bytes());
        digest.update(&self.cpu_millis.to_le_bytes());
        digest.update(&self.memory_bytes.to_le_bytes());
        digest.update(&self.timeout_secs.to_le_bytes());
        digest.update(self.image.as_bytes());

        receipts::claim(
            manager.workloads.database(),
            self.request_id,
            *digest.finalize().as_bytes(),
            chrono::Utc::now().timestamp().unsigned_abs(),
            self.timeout_secs,
        )
        .map_err(|error| failure(Code::Internal, error))
    }

    /// Keep the workspace private and writable while preserving the runtime's
    /// read grants for executables and their shared libraries.
    fn workload(self, id: Uuid, expires_at: u64) -> WorkloadStartRequest {
        let policy = RuntimeSandboxPolicy {
            working_directory: Some("/tmp".into()),
            filesystem: vec![RuntimeSandboxPathRule::directory(
                "/tmp",
                RuntimeSandboxAccessMode::ReadWrite,
            )],
            network: RuntimeSandboxNetworkMode::Blocked,
        };

        WorkloadStartRequest {
            id: Some(id),
            name: format!("sandbox-{id}"),
            owner: Some(WorkloadOwner::Sandbox { expires_at }),
            execution_platform: self.platform,
            isolation_mode: IsolationMode::Sandboxed,
            isolation_profile: None,
            execution: ResolvedExecutionSpec {
                sandbox_policy: Some(policy),
                resolved_execution: None,
                image: self.image,
                command: vec![
                    MANTISSA_SANDBOX_HELPER_PATH.into(),
                    HOLD.into(),
                    id.simple().to_string(),
                ],
                tty: false,
                cpu_millis: self.cpu_millis,
                memory_bytes: self.memory_bytes,
                gpu: self.gpu,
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
            },
            gpu_device_ids: Vec::new(),
            slot_ids: Vec::new(),
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
        }
    }
}

impl SandboxManager {
    /// Pin the image once and use ordinary workload leases for the entire lifetime.
    pub(super) async fn admit(
        &self,
        submission: Submission,
        id: Uuid,
        expires_at: u64,
    ) -> Result<(), SandboxError> {
        let _guard = self
            .workloads
            .begin_workload_submission()
            .map_err(|error| failure(Code::WorkerUnavailable, error))?;
        let mut request = submission.workload(id, expires_at);
        self.workloads
            .resolve_execution(&mut request.execution, request.execution_platform)
            .await
            .map_err(|error| failure(Code::InvalidRequest, error))?;

        if chrono::Utc::now().timestamp().unsigned_abs() >= expires_at {
            return Err(failure(
                Code::NoCapacity,
                "sandbox expired while resolving its image",
            ));
        }

        self.launch(request, Default::default(), id)
            .await
            .map_err(|error| failure(Code::NoCapacity, error))?;

        Ok(())
    }
}
