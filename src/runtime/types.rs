use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use thiserror::Error;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};

use crate::runtime::registry_auth::RegistryAuth;
use crate::workload::model::{ExecutionPlatform, IsolationMode};

pub use mantissa_sandbox_policy::{
    RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathKind,
    RuntimeSandboxPathRule, RuntimeSandboxPolicy, RuntimeSandboxPolicyCodecError,
};

/// Errors returned by runtime backends.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum RuntimeError {
    #[error("Runtime backend error (status={status_code:?}): {message}")]
    Backend {
        status_code: Option<u16>,
        message: String,
    },

    #[error("Runtime instance not found: {0}")]
    NotFound(String),

    #[error("Runtime operation timeout")]
    Timeout,

    #[error("Workload startup deadline exceeded while {0}")]
    StartupTimeout(&'static str),

    /// A bounded boot diagnostic suitable for task and service status.
    #[error("Workload startup failed: {0}")]
    StartupFailed(String),

    #[error("Guest control unavailable: {0}")]
    GuestControlUnavailable(String),

    #[error("Previous runtime boot cleanup is pending: {0}")]
    CleanupPending(String),

    #[error("Runtime operation failed: {0}")]
    OperationFailed(String),
}

impl RuntimeError {
    /// Builds one backend error that preserves an engine-specific status code when available.
    pub fn backend(status_code: Option<u16>, message: impl Into<String>) -> Self {
        Self::Backend {
            status_code,
            message: message.into(),
        }
    }

    /// Returns the optional backend status code carried by one runtime error.
    pub fn status_code(&self) -> Option<u16> {
        match self {
            Self::Backend { status_code, .. } => *status_code,
            _ => None,
        }
    }
}

/// Result type shared by all runtime backend operations.
pub type RuntimeResult<T> = Result<T, RuntimeError>;

/// Monotonic budget shared by local launch steps that can start one workload attempt.
#[derive(Clone, Copy, Debug, Default)]
pub struct StartupDeadline(Option<tokio::time::Instant>);

impl StartupDeadline {
    /// Sets the end of a new launch budget before image or runtime work begins.
    pub(crate) fn after(timeout: Duration) -> Self {
        Self(Some(tokio::time::Instant::now() + timeout))
    }

    /// Enforces the backend limit even when a caller supplies a longer or unlimited budget.
    pub(crate) fn limit(self, timeout: Duration) -> Self {
        let latest = tokio::time::Instant::now() + timeout;

        Self(Some(self.0.map_or(latest, |at| at.min(latest))))
    }

    /// Prevents a completed blocking operation from handing work to the next stage after expiry.
    pub(crate) fn check(self, stage: &'static str) -> RuntimeResult<()> {
        if self.0.is_some_and(|at| tokio::time::Instant::now() >= at) {
            return Err(RuntimeError::StartupTimeout(stage));
        }

        Ok(())
    }

    /// Bounds a wait that may be dropped safely while preserving its normal error type.
    pub(crate) async fn run<T>(
        self,
        stage: &'static str,
        operation: impl Future<Output = T>,
    ) -> RuntimeResult<T> {
        self.check(stage)?;

        match self.0 {
            Some(at) => tokio::time::timeout_at(at, operation)
                .await
                .map_err(|_| RuntimeError::StartupTimeout(stage)),
            None => Ok(operation.await),
        }
    }
}

/// Stable handle used to address one runtime instance.
pub type RuntimeHandle = String;

/// Selects workload inventory for reconciliation or full inventory for mount-user safety checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeListScope {
    /// Includes unmanaged instances whose mounts can prevent safe volume cleanup.
    All,
    /// Includes ownership-labelled Mantissa instances, including stopped workloads needing repair.
    Workloads,
    /// Include disposable helpers so repair can remove checks abandoned during launch.
    WorkloadsAndChecks,
}

/// Stable backend-qualified reference used to route follow-up operations for one runtime instance.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RuntimeInstanceRef {
    pub backend_kind: String,
    pub handle: RuntimeHandle,
}

impl RuntimeInstanceRef {
    /// Builds one backend-qualified runtime reference.
    pub fn new(backend_kind: impl Into<String>, handle: impl Into<RuntimeHandle>) -> Self {
        Self {
            backend_kind: backend_kind.into(),
            handle: handle.into(),
        }
    }
}

/// Exit status returned by a command executed inside one running runtime instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeExecResult {
    pub exit_code: Option<i64>,
}

/// Stream selector used by runtime log frames.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeLogStream {
    StdOut,
    StdErr,
    Console,
}

/// One ordered chunk returned by one runtime log or attach stream.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeLogFrame {
    pub stream: RuntimeLogStream,
    pub message: Vec<u8>,
}

/// Request options supported by runtime log streaming.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeLogsOptions {
    pub follow: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub timestamps: bool,
    pub tail: String,
}

impl Default for RuntimeLogsOptions {
    /// Builds sane defaults for task log streaming across supported backends.
    fn default() -> Self {
        Self {
            follow: false,
            stdout: true,
            stderr: true,
            timestamps: false,
            tail: "all".to_string(),
        }
    }
}

impl RuntimeLogsOptions {
    /// Normalizes operator input so runtimes always receive explicit stream selection.
    pub fn normalized(&self) -> Self {
        let mut normalized = self.clone();
        if !normalized.stdout && !normalized.stderr {
            normalized.stdout = true;
            normalized.stderr = true;
        }

        let tail = normalized.tail.trim();
        normalized.tail = if tail.is_empty() {
            "all".to_string()
        } else {
            tail.to_string()
        };
        normalized
    }
}

/// Request options supported by interactive runtime attach sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeAttachOptions {
    pub logs: bool,
    pub stream: bool,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub detach_keys: Option<String>,
    pub tty: bool,
    pub tty_width: Option<u16>,
    pub tty_height: Option<u16>,
}

impl Default for RuntimeAttachOptions {
    /// Builds sane defaults for interactive task attach sessions.
    fn default() -> Self {
        Self {
            logs: false,
            stream: true,
            stdin: true,
            stdout: true,
            stderr: true,
            detach_keys: None,
            tty: false,
            tty_width: None,
            tty_height: None,
        }
    }
}

/// Queue resizes alongside keystrokes so a command sees the size set before it ran.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeExecInput {
    Data(Vec<u8>),
    Resize { width: u16, height: u16 },
}

impl From<Vec<u8>> for RuntimeExecInput {
    /// Let attach sessions use the same guest input writer for plain stdin.
    fn from(bytes: Vec<u8>) -> Self {
        Self::Data(bytes)
    }
}

/// Request options supported by interactive runtime exec sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeExecOptions {
    pub command: Vec<String>,
    /// Ask Docker to interrupt an abandoned sandbox terminal. Task exec clients
    /// can detach deliberately and leave the command running.
    pub interrupt_on_disconnect: bool,
    pub stdin: bool,
    pub stdout: bool,
    pub stderr: bool,
    pub tty: bool,
    pub detach_keys: Option<String>,
    pub tty_width: Option<u16>,
    pub tty_height: Option<u16>,
}

impl Default for RuntimeExecOptions {
    /// Connect all three streams and leave terminal allocation to the caller.
    fn default() -> Self {
        Self {
            command: Vec::new(),
            interrupt_on_disconnect: false,
            stdin: true,
            stdout: true,
            stderr: true,
            tty: false,
            detach_keys: None,
            tty_width: None,
            tty_height: None,
        }
    }
}

/// Parameters describing how one backend should create a runtime instance.
#[derive(Clone, Default)]
pub struct RuntimeCreateRequest {
    pub name: String,
    pub image: super::records::RuntimeImage,
    /// Opts a fresh microVM into retaining its private disk on successful exit.
    pub session_disk: Option<crate::images::SessionDisk>,
    pub boot: Option<crate::images::PreparedBoot>,
    pub launch: Option<super::records::RuntimeLaunchIdentity>,
    pub startup_deadline: StartupDeadline,
    pub execution_platform: ExecutionPlatform,
    pub isolation_mode: IsolationMode,
    pub isolation_profile: Option<String>,
    pub required_features: Vec<String>,
    pub sandbox_policy: Option<RuntimeSandboxPolicy>,
    pub labels: Option<HashMap<String, String>>,
    pub command: Option<Vec<String>>,
    pub tty: bool,
    pub open_stdin: bool,
    pub env_vars: Option<zeroize::Zeroizing<Vec<String>>>,
    pub secret_files: Option<super::records::RuntimeSecretFiles>,
    pub ports: Vec<RuntimePortBinding>,
    pub attachments: Vec<super::records::RuntimeAttachment>,
    pub block_volumes: Vec<super::records::RuntimeBlockVolume>,
    pub resource_limits: ResourceLimits,
    pub reservation: Option<super::resources::RuntimeReservation>,
    pub dns_servers: Option<Vec<String>>,
    pub gpu_device_ids: Option<Vec<String>>,
    pub networks: Vec<RuntimeNetworkConfig>,
}

/// Address and link settings reserved before a backend prepares its network devices.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeNetworkConfig {
    pub network_id: uuid::Uuid,
    pub attachment_id: uuid::Uuid,
    pub host_interface: String,
    pub address: IpAddr,
    pub prefix: u8,
    pub mac: String,
    pub mtu: u32,
    pub resolver: IpAddr,
}

/// Runtime-neutral host port binding passed to OCI-like backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimePortBinding {
    pub target_port: u16,
    pub host_port: u16,
    pub host_ip: String,
    pub protocol: RuntimePortProtocol,
}

/// Runtime-neutral transport protocol for a port binding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimePortProtocol {
    Tcp,
    Udp,
}

impl RuntimePortProtocol {
    /// Returns the suffix expected by OCI/Docker port maps.
    pub const fn as_port_key_suffix(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

pub use crate::workload::types::{WorkloadRestartPolicy, WorkloadRestartPolicyKind};

/// Application limits kept separate from the scheduler's runtime allowance.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResourceLimits {
    pub memory_bytes: Option<u64>,
    pub cpu_millis: Option<u64>,
}

impl ResourceLimits {
    /// Retains application units so each backend performs its own API conversion.
    pub fn from_requests(cpu_millis: u64, memory_bytes: u64) -> Self {
        Self {
            memory_bytes: (memory_bytes != 0).then_some(memory_bytes),
            cpu_millis: (cpu_millis != 0).then_some(cpu_millis),
        }
    }
}

impl std::fmt::Debug for RuntimeCreateRequest {
    /// Reports launch identity without exposing decrypted environment variables.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RuntimeCreateRequest")
            .field("name", &self.name)
            .field("image", &self.image)
            .field("execution_platform", &self.execution_platform)
            .field("resource_limits", &self.resource_limits)
            .field("attachments", &self.attachments)
            .finish_non_exhaustive()
    }
}

/// Runtime configuration bits surfaced through inspect responses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeConfigInfo {
    /// Match a recovered VM to the exact workload attempt before adopting its result.
    pub image_owner: Option<crate::images::ImageOwner>,
    pub tty: Option<bool>,
}

/// Runtime process state surfaced through inspect responses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStateInfo {
    pub raw_status: Option<String>,
    pub running: Option<bool>,
    pub pid: Option<i64>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
}

/// Runtime-specific network attachment target used by the networking layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuntimeAttachmentTarget {
    NetworkNamespacePid(i32),
    NetworkNamespacePath(String),
    TapDevice(RuntimeTapTarget),
}

/// Identifies the only host user and runtime launch allowed to use a TAP.
#[derive(Clone, Debug)]
pub struct RuntimeTapTarget {
    pub launch_id: uuid::Uuid,
    pub uid: u32,
    pub egress: Option<crate::config::MicrovmEgressConfig>,
    pub(crate) provisioning: std::sync::Arc<tokio::sync::Mutex<TapProvisioning>>,
    #[cfg(target_os = "linux")]
    pub(crate) firewalls: std::sync::Arc<crate::network::attachment::TapFirewallInventory>,
}

impl PartialEq for RuntimeTapTarget {
    /// Compares the launch and its shared permission without taking the provisioning lock.
    fn eq(&self, other: &Self) -> bool {
        self.launch_id == other.launch_id
            && self.uid == other.uid
            && self.egress == other.egress
            && std::sync::Arc::ptr_eq(&self.provisioning, &other.provisioning)
    }
}

impl Eq for RuntimeTapTarget {}

/// Serializes link provisioning with boot and cleanup because callers hold
/// targets after the backend returns. A live guest retains its TAP descriptor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TapProvisioning {
    Create,
    Repair,
    Closed,
}

/// One runtime network endpoint surfaced by inspect responses.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeNetworkEndpoint {
    pub name: String,
    pub ip_address: Option<String>,
}

/// One host path mounted into a runtime instance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeMount {
    /// Path on the host that provides the mounted files.
    pub source: String,
    /// Path where the source is visible inside the runtime instance.
    pub destination: String,
}

/// Generic metadata returned by runtime list and inspect operations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub labels: HashMap<String, String>,
    pub status: String,
    pub state: RuntimeStateInfo,
    pub created: i64,
    pub config: RuntimeConfigInfo,
    pub network_endpoints: Vec<RuntimeNetworkEndpoint>,
    pub mounts: Vec<RuntimeMount>,
    pub block_volume_ids: Vec<uuid::Uuid>,
}

/// Point-in-time resource usage sample for one runtime instance.
///
/// CPU usage is cumulative nanoseconds consumed since runtime creation. Callers
/// compute rates from deltas so the runtime backend stays a thin accounting
/// adapter. Memory usage is a point-in-time pressure estimate that runtime
/// backends should normalize away from easily reclaimable cache when possible.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RuntimeUsageSample {
    pub runtime_id: String,
    pub boot_generation: Option<u64>,
    pub sampled_at_unix_ms: u64,
    pub cpu_usage_nanos: u64,
    pub memory_current_bytes: u64,
    pub host_vmm: Option<RuntimeVmmUsage>,
}

/// Host cgroup counters for a VM, kept separate from application autoscaling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuntimeVmmUsage {
    pub sampled_at_unix_ms: u64,
    pub cpu_usage_nanos: u64,
    pub memory_current_bytes: u64,
}

/// Capability flags exposed by one runtime backend.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeCapabilities {
    pub exec: bool,
    pub interactive_exec: bool,
    pub logs: bool,
    pub attach: bool,
    pub lifecycle_events: bool,
}

impl RuntimeCapabilities {
    /// Converts one backend capability bitset into canonical cluster-visible feature flags.
    pub fn feature_flags(&self) -> Vec<String> {
        let mut flags = Vec::new();
        if self.exec {
            flags.push("exec".to_string());
        }
        if self.interactive_exec {
            flags.push("interactive_exec".to_string());
        }
        if self.logs {
            flags.push("logs".to_string());
        }
        if self.attach {
            flags.push("attach".to_string());
        }
        if self.lifecycle_events {
            flags.push("lifecycle_events".to_string());
        }
        flags
    }

    /// Returns the union of two backend capability sets.
    pub fn merged(self, other: Self) -> Self {
        Self {
            exec: self.exec || other.exec,
            interactive_exec: self.interactive_exec || other.interactive_exec,
            logs: self.logs || other.logs,
            attach: self.attach || other.attach,
            lifecycle_events: self.lifecycle_events || other.lifecycle_events,
        }
    }
}

pub use super::support::{RuntimeSupportContract, RuntimeSupportProfile};

/// Bounded notifications identify which runtime to inspect for current state.
#[derive(Clone)]
pub struct RuntimeEvents {
    backend_kind: String,
    sender: MpscSender<RuntimeInstanceRef>,
}

impl RuntimeEvents {
    /// Binds a driver's reports to the backend identity assigned by RuntimeSet.
    pub(crate) fn new(backend_kind: String, sender: MpscSender<RuntimeInstanceRef>) -> Self {
        Self {
            backend_kind,
            sender,
        }
    }

    /// Queues a reconciliation hint. A full queue already has work to trigger a scan.
    pub fn changed(&self, handle: &str) -> bool {
        use tokio::sync::mpsc::error::TrySendError;

        match self.sender.try_reserve() {
            Ok(permit) => {
                permit.send(RuntimeInstanceRef::new(self.backend_kind.clone(), handle));
                true
            }
            Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Closed(_)) => false,
        }
    }

    /// Lets drivers stop waiting for events once workload management shuts down.
    pub async fn closed(&self) {
        self.sender.closed().await;
    }
}

/// Interface for backend-specific runtime management operations.
#[allow(
    clippy::double_must_use,
    reason = "async_trait adds must_use to the future"
)]
#[async_trait]
pub trait RuntimeBackend {
    /// Returns a local startup budget for backends that bound the complete launch attempt.
    fn startup_timeout(&self) -> Option<Duration> {
        None
    }

    /// Retains scheduler capacity for durable instances until their cleanup completes,
    /// including instances whose workload record was deleted or marked failed.
    fn owned_slots(&self) -> RuntimeResult<std::collections::BTreeMap<u64, uuid::Uuid>> {
        Ok(Default::default())
    }

    /// Lets individual release operations check ownership without copying full inventory.
    fn owns_slot(&self, slot_id: u64) -> RuntimeResult<bool> {
        Ok(self.owned_slots()?.contains_key(&slot_id))
    }

    /// Lists isolated PCI addresses the backend can attach to microVMs on this node.
    fn vfio_gpu_addresses(&self) -> &[String] {
        &[]
    }

    /// Report hardware properties only for addresses the backend can actually attach.
    fn vfio_gpu_capabilities(&self, _address: &str) -> Option<&crate::gpu::GpuCapabilities> {
        None
    }

    /// Retains GPU assignments while the VM or its cleanup still owns the devices.
    fn owned_gpus(&self) -> std::collections::BTreeMap<String, uuid::Uuid> {
        Default::default()
    }

    /// Check a single GPU before releasing it to the scheduler.
    fn owns_gpu(&self, device_id: &str) -> bool {
        self.owned_gpus().contains_key(device_id)
    }

    /// Report physical cards still attached to containers before the worker
    /// releases a GPU reservation, even when the workload record is gone.
    async fn attached_gpu_uuids(&self) -> RuntimeResult<std::collections::HashSet<String>> {
        Ok(Default::default())
    }

    /// Creates one new runtime instance and returns its backend handle.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<RuntimeHandle>;

    /// Prepares runtime devices before host attachment provisioning. OCI backends start the
    /// namespace-owning process here, while VM backends can keep the guest payload stopped.
    async fn prepare_instance(&self, runtime_id: &str) -> RuntimeResult<()>;

    /// Resolves this network's attachment target even when its workload has not started yet.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>>;

    /// Applies the reserved network settings inside a prepared runtime after host links exist.
    /// VM backends use this stage to verify guest readiness and configure its interfaces.
    /// Repeated calls must be safe because attachment repair shares the launch configuration path.
    async fn configure_instance_networks(
        &self,
        runtime_id: &str,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()>;

    /// Starts the workload after host attachments and runtime network configuration succeed.
    /// OCI processes already started during preparation need no further launch operation.
    async fn start_instance(&self, runtime_id: &str) -> RuntimeResult<()>;

    /// Stops one existing runtime instance.
    async fn stop_instance(&self, runtime_id: &str, timeout: Option<Duration>)
    -> RuntimeResult<()>;

    /// Drops a stopped VM's device access while its authorized retry still owns the private disk.
    async fn release_stopped_boot(&self, _runtime_id: &str) -> RuntimeResult<()> {
        Err(RuntimeError::OperationFailed(
            "runtime does not support retaining a stopped boot's disk".into(),
        ))
    }

    /// Executes one non-interactive command inside one running instance.
    async fn exec_instance(
        &self,
        _runtime_id: &str,
        _command: &[String],
        _timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        Err(RuntimeError::OperationFailed(
            "runtime exec is not supported by this backend".to_string(),
        ))
    }

    /// Starts one streamed exec session inside one running instance.
    async fn exec_instance_stream(
        &self,
        _runtime_id: &str,
        _options: &RuntimeExecOptions,
        _output_tx: MpscSender<RuntimeLogFrame>,
        _input_rx: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        Err(RuntimeError::OperationFailed(
            "interactive runtime exec is not supported by this backend".to_string(),
        ))
    }

    /// Streams ordered runtime log frames into the provided bounded channel.
    async fn stream_instance_logs(
        &self,
        _runtime_id: &str,
        _options: &RuntimeLogsOptions,
        _logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        Err(RuntimeError::OperationFailed(
            "runtime log streaming is not supported by this backend".to_string(),
        ))
    }

    /// Attaches to one runtime instance stdio stream using bounded channels.
    async fn attach_instance(
        &self,
        _runtime_id: &str,
        _options: &RuntimeAttachOptions,
        _output_tx: MpscSender<RuntimeLogFrame>,
        _input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        Err(RuntimeError::OperationFailed(
            "runtime attach is not supported by this backend".to_string(),
        ))
    }

    /// Restarts one existing runtime instance.
    async fn restart_instance(
        &self,
        runtime_id: &str,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()>;

    /// Removes one runtime instance from the backend.
    async fn remove_instance(
        &self,
        runtime_id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> RuntimeResult<()>;

    /// Lists instances in the requested scope, including stopped instances needed for cleanup.
    async fn list_instances(&self, scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>>;

    /// Returns inspect-level metadata for one runtime instance.
    async fn inspect_instance(&self, runtime_id: &str) -> RuntimeResult<RuntimeInfo>;

    /// Returns a point-in-time usage sample for one runtime instance.
    async fn sample_instance_usage(&self, _runtime_id: &str) -> RuntimeResult<RuntimeUsageSample> {
        Err(RuntimeError::OperationFailed(
            "runtime usage sampling is not supported by this backend".to_string(),
        ))
    }

    /// Returns whether the named image is already present in the local image store.
    async fn image_present(&self, _image: &str) -> RuntimeResult<bool> {
        Ok(false)
    }

    /// Pulls with workload credentials, or the backend's node credentials when none are supplied.
    async fn pull_image(
        &self,
        image: &str,
        registry_auth: Option<&RegistryAuth>,
    ) -> RuntimeResult<()>;

    /// Checks whether this backend can currently admit new instances.
    async fn check_health(&self) -> RuntimeResult<()> {
        Ok(())
    }

    /// Reports the optional capabilities implemented by this runtime backend.
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities::default()
    }

    /// Reports the cluster-visible runtime support metadata advertised by this backend.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        RuntimeSupportProfile::from_oci_capabilities(self.capabilities())
    }

    /// Streams runtime lifecycle events into the provided queue until the stream ends.
    async fn watch_runtime_events(&self, _events: RuntimeEvents) -> RuntimeResult<()> {
        Ok(())
    }
}

#[cfg(test)]
mod startup_tests {
    use super::*;

    /// A later stage must not poll its operation after an earlier wait exhausts the budget.
    #[tokio::test]
    async fn startup_deadline_is_shared_across_launch_stages() {
        let deadline = StartupDeadline::after(Duration::from_millis(10));

        let preparation = deadline
            .run(
                "preparing the application disk",
                std::future::pending::<()>(),
            )
            .await;

        assert_eq!(
            preparation,
            Err(RuntimeError::StartupTimeout(
                "preparing the application disk"
            ))
        );

        let boot: RuntimeResult<()> = deadline
            .run("booting the microVM", async {
                panic!("expired startup must not begin booting the VM");
            })
            .await;

        assert_eq!(
            boot,
            Err(RuntimeError::StartupTimeout("booting the microVM"))
        );
    }
}
