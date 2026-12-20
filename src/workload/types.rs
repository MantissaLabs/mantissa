use mantissa_client::gpu::GpuRequest;
use serde::{Deserialize, Serialize};
use std::time::Duration;
use uuid::Uuid;

use crate::scheduler::placement::PlacementPolicy;
use crate::workload::model::{
    WorkloadEnvironmentVariable, WorkloadSecretFile, WorkloadSecretReference, WorkloadVolumeMount,
};

/// Validates that one schedulable workload declares bounded CPU and memory resources.
pub fn validate_execution_resource_request(
    context: &str,
    cpu_millis: u64,
    memory_bytes: u64,
) -> Result<(), anyhow::Error> {
    if cpu_millis == 0 && memory_bytes == 0 {
        return Err(anyhow::anyhow!(
            "{context} must request non-zero cpu_millis and memory_bytes"
        ));
    }
    if cpu_millis == 0 {
        return Err(anyhow::anyhow!(
            "{context} must request non-zero cpu_millis"
        ));
    }
    if memory_bytes == 0 {
        return Err(anyhow::anyhow!(
            "{context} must request non-zero memory_bytes"
        ));
    }
    Ok(())
}

/// Transport protocol used by one node-local runtime port binding.
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadPortProtocol {
    #[default]
    Tcp,
    Udp,
}

impl WorkloadPortProtocol {
    /// Returns the Docker-compatible wire suffix for this port protocol.
    pub const fn as_runtime_suffix(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Node-local host port binding attached to one workload execution.
///
/// This is intentionally distinct from service `public_port`: a host port binds on the node that
/// runs the workload, while `public_port` represents a cluster-level NodePort endpoint.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadPortBinding {
    pub name: String,
    pub target_port: u16,
    pub host_port: u16,
    pub host_ip: String,
    #[serde(default)]
    pub protocol: WorkloadPortProtocol,
}

/// Shared execution-side launch shape reused by every controller.
///
/// Terminology:
/// - This type describes *how something should execute*.
/// - It also carries the scheduler-side placement policy because every controller reuses the same
///   launch path once it decides a workload should exist.
/// - It does not describe *who owns the lifecycle semantics*.
/// - A direct task, a service replica, a job attempt, and an agent run can all reuse the same
///   execution shape while differing in control-plane behavior.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(bound(serialize = "N: Serialize", deserialize = "N: Deserialize<'de>"))]
pub struct ExecutionSpec<N> {
    #[serde(default)]
    pub resolved_execution: Option<crate::workload::execution::ResolvedExecution>,
    #[serde(default)]
    pub sandbox_policy: Option<crate::runtime::types::RuntimeSandboxPolicy>,
    pub image: String,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub tty: bool,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    #[serde(default)]
    pub gpu: GpuRequest,
    #[serde(default)]
    pub restart_policy: Option<WorkloadRestartPolicy>,
    #[serde(default)]
    pub termination_grace_period_secs: Option<u32>,
    #[serde(default)]
    pub pre_stop_command: Option<Vec<String>>,
    #[serde(default)]
    pub liveness: Option<WorkloadLivenessProbe>,
    #[serde(default)]
    pub env: Vec<WorkloadEnvironmentVariable>,
    #[serde(default)]
    pub registry_auth: Option<WorkloadSecretReference>,
    #[serde(default)]
    pub secret_files: Vec<WorkloadSecretFile>,
    #[serde(default)]
    pub volumes: Vec<WorkloadVolumeMount>,
    #[serde(default)]
    pub networks: Vec<N>,
    #[serde(default)]
    pub ports: Vec<WorkloadPortBinding>,
    #[serde(default)]
    pub placement: PlacementPolicy,
}

impl<N> ExecutionSpec<N> {
    /// Keeps controller placement and workload admission on the same runtime feature checks.
    pub(crate) fn required_runtime_features(&self) -> Vec<String> {
        required_runtime_features(
            self.pre_stop_command.as_deref(),
            self.liveness.as_ref(),
            ExecutionFeatures {
                tty: self.tty,
                mounts: !self.volumes.is_empty(),
                networks: !self.networks.is_empty(),
                secret_files: !self.secret_files.is_empty(),
                policy: self.sandbox_policy.is_some()
                    || self
                        .resolved_execution
                        .as_ref()
                        .is_some_and(|resolved| resolved.sandbox_policy.is_some()),
                ports: !self.ports.is_empty(),
                gpu: !self.gpu.is_empty(),
            },
        )
    }

    /// Rebuilds this execution spec while remapping the network entry type.
    pub fn map_networks<M, F>(&self, mut mapper: F) -> ExecutionSpec<M>
    where
        F: FnMut(&N) -> M,
    {
        ExecutionSpec {
            resolved_execution: self.resolved_execution.clone(),
            sandbox_policy: self.sandbox_policy.clone(),
            image: self.image.clone(),
            command: self.command.clone(),
            tty: self.tty,
            cpu_millis: self.cpu_millis,
            memory_bytes: self.memory_bytes,
            gpu: self.gpu.clone(),
            restart_policy: self.restart_policy.clone(),
            termination_grace_period_secs: self.termination_grace_period_secs,
            pre_stop_command: self.pre_stop_command.clone(),
            liveness: self.liveness.clone(),
            env: self.env.clone(),
            registry_auth: self.registry_auth.clone(),
            secret_files: self.secret_files.clone(),
            volumes: self.volumes.clone(),
            networks: self.networks.iter().map(&mut mapper).collect(),
            ports: self.ports.clone(),
            placement: self.placement.clone(),
        }
    }
}

/// Optional execution inputs which require explicit support from the same backend.
#[derive(Default)]
pub(crate) struct ExecutionFeatures {
    pub tty: bool,
    pub mounts: bool,
    pub networks: bool,
    pub secret_files: bool,
    pub policy: bool,
    pub ports: bool,
    pub gpu: bool,
}

/// Derives the runtime feature flags required to execute one workload intent safely.
pub(crate) fn required_runtime_features(
    pre_stop_command: Option<&[String]>,
    liveness: Option<&WorkloadLivenessProbe>,
    requested: ExecutionFeatures,
) -> Vec<String> {
    let mut features = [
        (requested.tty, "tty"),
        (requested.mounts, "mounts"),
        (requested.networks, "network-attachments"),
        (requested.secret_files, "secret-files"),
        (requested.policy, "sandbox-policy"),
        (requested.ports, "host-ports"),
        (requested.gpu, "gpu"),
    ]
    .into_iter()
    .filter(|(required, _)| *required)
    .map(|(_, name)| name.to_string())
    .collect::<Vec<_>>();

    if pre_stop_command.is_some()
        || matches!(
            liveness.map(|probe| probe.kind),
            Some(WorkloadLivenessProbeKind::Exec)
        )
    {
        features.push("exec".to_string());
    }

    features.sort_unstable();
    features
}

/// Execution spec variant used after network references have already been
/// resolved to concrete UUIDs.
pub type ResolvedExecutionSpec = ExecutionSpec<Uuid>;

/// Admission behavior requested by the controller that owns a workload group.
///
/// `Incremental` is the current batch-aware scheduling behavior. `Gang`
/// requests strict all-or-nothing admission for controller-derived workload
/// groups on controllers that have wired the grouped admission path.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadAdmissionMode {
    #[default]
    Incremental,
    Gang,
}

/// Shared admission policy selected by higher-level workload controllers.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadAdmissionPolicy {
    #[serde(default)]
    pub mode: WorkloadAdmissionMode,
}

impl Default for WorkloadAdmissionPolicy {
    fn default() -> Self {
        Self {
            mode: WorkloadAdmissionMode::Incremental,
        }
    }
}

/// Shared deployment deadline policy selected by workload-owning controllers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadDeploymentPolicy {
    pub progress_deadline_secs: u32,
    pub healthy_deadline_secs: u32,
    pub min_healthy_secs: u32,
}

impl Default for WorkloadDeploymentPolicy {
    /// Returns the default deployment deadline policy for workload controllers.
    fn default() -> Self {
        Self {
            progress_deadline_secs: 600,
            healthy_deadline_secs: 600,
            min_healthy_secs: 1,
        }
    }
}

impl WorkloadDeploymentPolicy {
    /// Returns the launch-progress deadline with a runtime-safe lower bound.
    pub fn progress_deadline_secs(&self) -> u32 {
        self.progress_deadline_secs.max(1)
    }

    /// Returns the workload startup deadline with a runtime-safe lower bound.
    pub fn healthy_deadline_secs(&self) -> u32 {
        self.healthy_deadline_secs.max(1)
    }

    /// Returns the maximum wall-clock window without healthy-replica progress.
    pub fn progress_deadline(&self) -> Duration {
        Duration::from_secs(u64::from(self.progress_deadline_secs()))
    }

    /// Returns the maximum time one workload attempt may take to become deployment-healthy.
    pub fn healthy_deadline(&self) -> Duration {
        Duration::from_secs(u64::from(self.healthy_deadline_secs()))
    }

    /// Returns the stability window required before healthy state unblocks deployment.
    pub fn min_healthy(&self) -> Duration {
        Duration::from_secs(u64::from(self.min_healthy_secs))
    }
}

/// Default liveness probe interval in milliseconds.
fn default_liveness_interval_ms() -> u64 {
    10_000
}

/// Default liveness probe timeout in milliseconds.
fn default_liveness_timeout_ms() -> u64 {
    3_000
}

/// Default liveness probe failure threshold before the runtime restarts a workload.
fn default_liveness_failure_threshold() -> u32 {
    3
}

/// Default warm-up delay before liveness failures are enforced.
fn default_liveness_start_period_ms() -> u64 {
    30_000
}

/// Transport style used by local liveness probing.
#[derive(
    Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash, Default,
)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadLivenessProbeKind {
    #[default]
    Exec,
    Http,
    Tcp,
}

/// Liveness probe evaluated by the local runtime for one running workload instance.
///
/// This is execution/runtime policy, not controller policy.
/// Service readiness, job retries, and agent interaction remain separate higher-level concerns.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadLivenessProbe {
    #[serde(default)]
    pub kind: WorkloadLivenessProbeKind,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default = "default_liveness_interval_ms")]
    pub interval_ms: u64,
    #[serde(default = "default_liveness_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default = "default_liveness_failure_threshold")]
    pub failure_threshold: u32,
    #[serde(default = "default_liveness_start_period_ms")]
    pub start_period_ms: u64,
}

impl WorkloadLivenessProbe {
    /// Returns the effective local liveness probe period.
    pub fn interval(&self) -> Duration {
        Duration::from_millis(self.interval_ms)
    }

    /// Returns the maximum execution time allowed for one liveness probe.
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms)
    }

    /// Returns the normalized consecutive failure threshold.
    pub fn failure_threshold(&self) -> u32 {
        self.failure_threshold.max(1)
    }

    /// Returns the delay before liveness failures start counting after a workload reaches running.
    pub fn start_period(&self) -> Duration {
        Duration::from_millis(self.start_period_ms)
    }

    /// Returns the HTTP path to probe when HTTP liveness is selected.
    pub fn http_path(&self) -> Option<&str> {
        match self.kind {
            WorkloadLivenessProbeKind::Http => Some(self.path.as_deref().unwrap_or("/")),
            WorkloadLivenessProbeKind::Exec | WorkloadLivenessProbeKind::Tcp => None,
        }
    }
}

/// Declarative restart behavior shared by direct tasks and service templates.
///
/// This policy belongs to the execution/runtime layer.
/// Finite job retries and agent rerun decisions live in their own controllers.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WorkloadRestartPolicy {
    pub name: WorkloadRestartPolicyKind,
    #[serde(default)]
    pub max_retry_count: Option<i32>,
}

/// Restart policy selector shared by every workload controller.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum WorkloadRestartPolicyKind {
    No,
    Always,
    OnFailure,
    UnlessStopped,
}
