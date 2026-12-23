#![allow(clippy::unwrap_used)]

use super::planner::{Assignment, RemoteStartPlan, SchedulingError, StartIntent};
use super::reservation::{
    DEFAULT_PREPARED_LEASE_TTL_MS, RemotePrepareRejection, RemotePrepareRejectionReason,
};
use super::state::is_volume_access_error;
use super::*;

use crate::agents::types::AGENT_ALLOW_NETWORK_ENV_VAR;
use crate::network::allocator::allocate_overlay_address;
use crate::network::attachment::{AttachmentProvisionerApi, AttachmentProvisioningRequest};
use crate::network::events::ForwardingEvent;
use crate::network::registry::NetworkRegistry;
use crate::network::types::{
    NetworkAttachmentDraft, NetworkAttachmentState, NetworkAttachmentValue, NetworkDriver,
    NetworkPeerState, NetworkPeerStateValue, NetworkSpecDraft, NetworkSpecValue,
};
use crate::registry::Registry;
use crate::runtime::set::RuntimeSet;
use crate::runtime::types::{
    ResourceLimits, RuntimeAttachOptions, RuntimeAttachmentTarget, RuntimeBackend,
    RuntimeCapabilities, RuntimeConfigInfo, RuntimeCreateRequest, RuntimeError, RuntimeExecInput,
    RuntimeExecOptions, RuntimeExecResult, RuntimeInfo, RuntimeListScope, RuntimeLogFrame,
    RuntimeLogStream, RuntimeLogsOptions, RuntimeMount, RuntimeNetworkConfig, RuntimeResult,
    RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeStateInfo, RuntimeSupportContract,
    RuntimeSupportProfile,
};
use crate::scheduler::digest::SchedulerDigestRegistry;
use crate::scheduler::{
    SlotCapacity, SlotReservationRequest, SlotSpec, SlotState, TaskLeaseIntent,
};
use crate::secrets::crypto::SecretKeyring;
use crate::secrets::registry::SecretRegistry;
use crate::services::registry::ServiceRegistry;
use crate::services::types::{
    PublicIngressPolicy, ServicePortProtocol, ServiceSpecValue, TaskTemplateNetworkRequirement,
    TaskTemplateSpecValue,
};
use crate::store::local::{LocalSessionStore, SecretMasterStore};
use crate::store::replicated::networks::{
    open_network_address_store, open_network_attachment_store, open_network_peer_store,
    open_network_spec_store,
};
use crate::store::replicated::peers::open_peers_store;
use crate::store::replicated::scheduler::open_scheduler_store;
use crate::store::replicated::scheduler_digests::open_scheduler_digest_store;
use crate::store::replicated::secrets::open_secret_store;
use crate::store::replicated::services::open_service_store;
use crate::store::replicated::volumes::{
    open_replicated_volume_capacity_request_store, open_replicated_volume_group_status_store,
    open_replicated_volume_plan_store, open_volume_node_store, open_volume_spec_store,
};
use crate::store::replicated::workloads::open_workload_store;
use crate::task::types::{TaskStateFilter, TaskStateKind};
use crate::topology::peers::PeerSchedulingState;
use crate::volumes::VolumeRegistry;
use crate::volumes::local::managed_volume_data_path;
use crate::volumes::replicated::{REPLICATED_VOLUME_FORMAT_VERSION, ReplicatedVolumeSupport};
use crate::volumes::types::{
    FilesystemOwnership, LocalVolumeSpec, ReplicatedVolumeGroupStatusValue, ReplicatedVolumePlan,
    ReplicatedVolumeSpec, SavedVolumeDescriptor, VolumeAccessMode, VolumeBindingMode, VolumeDriver,
    VolumeNodeState, VolumeNodeStateValue, VolumeReclaimPolicy, VolumeSpecDraft, VolumeSpecValue,
    VolumeStatus, compute_replicated_volume_group_id,
};
use crate::workload::model::{
    ExecutionPlatform, ServiceGenerationProgressRecord, WorkloadAdmissionGroupPhase,
    WorkloadAdmissionGroupRecord, WorkloadAdmissionState, WorkloadAgentRunMetadata, WorkloadOwner,
    WorkloadServiceMetadata, WorkloadStatus, WorkloadValue, WorkloadValueDraft,
    select_best_service_generation_progress_record, select_best_workload_value,
};
use crate::workload::service::{WorkloadService, read_owned_workload_status};
use crate::workload::types::{
    ExecutionSpec, ResolvedExecutionSpec, WorkloadLivenessProbe, WorkloadLivenessProbeKind,
    WorkloadRestartPolicyKind,
};
use ::mantissa_health::HealthMonitor;
use anyhow::{Result, anyhow};
use async_channel::bounded;
use async_trait::async_trait;
use capnp_rpc::new_client;
use chrono::{Duration as ChronoDuration, Utc};
use ed25519_dalek::SigningKey;
use mantissa_net::noise::NoiseKeys;
use mantissa_protocol::server::cluster_session;
use mantissa_store::gc::StoreGcPolicy;
use mantissa_volume::catalog::{ReplicaKey, SavedGuestVolume};
use std::cell::Cell;
use std::collections::{HashMap, HashSet, VecDeque};
use std::convert::TryFrom;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tempfile::tempdir;
use tokio::sync::{Notify, RwLock, mpsc};

type ExecCall = (String, Vec<String>, Option<std::time::Duration>);
type AttachCall = (String, RuntimeAttachOptions);
type ExecStreamCall = (String, RuntimeExecOptions);
type LogCall = (String, RuntimeLogsOptions);

/// Test session that either accepts workload repair hints or deliberately never responds.
struct WorkloadRepairHintSession {
    call_count: Rc<Cell<usize>>,
    respond: bool,
}

impl cluster_session::Server for WorkloadRepairHintSession {
    /// Records the hint and optionally leaves the RPC pending to exercise the sender timeout.
    async fn notify_workload_rows_available(
        self: Rc<Self>,
        _params: cluster_session::NotifyWorkloadRowsAvailableParams,
        _results: cluster_session::NotifyWorkloadRowsAvailableResults,
    ) -> Result<(), capnp::Error> {
        self.call_count.set(self.call_count.get().saturating_add(1));
        if self.respond {
            Ok(())
        } else {
            std::future::pending().await
        }
    }
}

/// A responsive peer should receive the best-effort workload repair hint normally.
#[tokio::test(flavor = "current_thread")]
async fn workload_repair_hint_completes_for_responsive_peer() {
    let call_count = Rc::new(Cell::new(0usize));
    let session: cluster_session::Client = new_client(WorkloadRepairHintSession {
        call_count: call_count.clone(),
        respond: true,
    });

    let result = send_workload_repair_hint(&session, Duration::from_millis(20)).await;

    assert!(result.is_ok());
    assert_eq!(call_count.get(), 1);
}

/// An unresponsive peer should release its caller when the repair-hint budget expires.
#[tokio::test(flavor = "current_thread")]
async fn workload_repair_hint_times_out_for_unresponsive_peer() {
    let call_count = Rc::new(Cell::new(0usize));
    let session: cluster_session::Client = new_client(WorkloadRepairHintSession {
        call_count: call_count.clone(),
        respond: false,
    });

    let result = send_workload_repair_hint(&session, Duration::from_millis(20)).await;

    assert!(matches!(result, Err(WorkloadRepairHintSendError::TimedOut)));
    assert_eq!(call_count.get(), 1);
}

/// Repair hints are admitted once per peer and become eligible again at the deadline.
#[test]
fn workload_repair_hint_reservation_is_constant_time_per_peer() {
    let peer_a = Uuid::new_v4();
    let peer_b = Uuid::new_v4();
    let now = Instant::now();
    let interval = Duration::from_secs(30);
    let mut next_hints = HashMap::new();

    assert!(reserve_workload_repair_hint(
        &mut next_hints,
        peer_a,
        now,
        interval
    ));
    assert!(!reserve_workload_repair_hint(
        &mut next_hints,
        peer_a,
        now + Duration::from_secs(29),
        interval
    ));
    assert!(reserve_workload_repair_hint(
        &mut next_hints,
        peer_b,
        now + Duration::from_secs(29),
        interval
    ));
    assert!(reserve_workload_repair_hint(
        &mut next_hints,
        peer_a,
        now + interval,
        interval
    ));
    assert_eq!(next_hints.len(), 2);
}

#[derive(Clone, Default)]
struct MockRuntimeBackend {
    capabilities: Option<RuntimeCapabilities>,
    created: Arc<AsyncMutex<Vec<String>>>,
    launch_stages: Arc<AsyncMutex<Vec<&'static str>>>,
    hold_payload_until_start: Arc<AtomicBool>,
    preparation_error: Arc<AsyncMutex<Option<RuntimeError>>>,
    network_configuration_error: Arc<AsyncMutex<Option<RuntimeError>>>,
    network_configuration_barrier: Arc<AsyncMutex<Option<Arc<tokio::sync::Barrier>>>>,
    network_configurations: Arc<AsyncMutex<Vec<Vec<RuntimeNetworkConfig>>>>,
    network_targets: Arc<AsyncMutex<HashMap<Uuid, RuntimeAttachmentTarget>>>,
    create_requests: Arc<AsyncMutex<Vec<RuntimeCreateRequest>>>,
    create_errors: Arc<AsyncMutex<VecDeque<RuntimeError>>>,
    exec_calls: Arc<AsyncMutex<Vec<ExecCall>>>,
    exec_delay: Arc<AsyncMutex<Option<std::time::Duration>>>,
    exec_results: Arc<AsyncMutex<VecDeque<RuntimeResult<RuntimeExecResult>>>>,
    stopped: Arc<AsyncMutex<Vec<String>>>,
    stop_timeouts: Arc<AsyncMutex<Vec<Option<std::time::Duration>>>>,
    stop_delay: Arc<AsyncMutex<Option<std::time::Duration>>>,
    stop_errors: Arc<AsyncMutex<HashMap<String, String>>>,
    remove_errors: Arc<AsyncMutex<HashMap<String, String>>>,
    attached_gpus: Arc<AsyncMutex<HashMap<String, String>>>,
    gpu_inventory_unavailable: Arc<AtomicBool>,
    removed: Arc<AsyncMutex<Vec<String>>>,
    remove_calls: Arc<AsyncMutex<Vec<(String, bool, bool)>>>,
    remove_delay: Arc<AsyncMutex<Option<std::time::Duration>>>,
    open_stdin: Arc<AsyncMutex<Vec<bool>>>,
    limits: Arc<AsyncMutex<Vec<ResourceLimits>>>,
    volume_mounts: Arc<AsyncMutex<Vec<Vec<crate::runtime::records::RuntimeAttachment>>>>,
    inspect: Arc<AsyncMutex<HashMap<String, RuntimeInfo>>>,
    inspect_calls: Arc<AsyncMutex<Vec<String>>>,
    listed: Arc<AsyncMutex<Vec<RuntimeInfo>>>,
    list_scopes: Arc<AsyncMutex<Vec<RuntimeListScope>>>,
    attach_calls: Arc<AsyncMutex<Vec<AttachCall>>>,
    attach_frames: Arc<AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>>,
    attach_inputs: Arc<AsyncMutex<HashMap<String, Vec<Vec<u8>>>>>,
    attach_errors: Arc<AsyncMutex<VecDeque<RuntimeError>>>,
    exec_stream_calls: Arc<AsyncMutex<Vec<ExecStreamCall>>>,
    exec_stream_frames: Arc<AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>>,
    exec_stream_inputs: Arc<AsyncMutex<HashMap<String, Vec<RuntimeExecInput>>>>,
    exec_stream_results: Arc<AsyncMutex<VecDeque<RuntimeResult<RuntimeExecResult>>>>,
    log_calls: Arc<AsyncMutex<Vec<LogCall>>>,
    log_frames: Arc<AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>>,
    log_errors: Arc<AsyncMutex<VecDeque<RuntimeError>>>,
    present_images: Arc<AsyncMutex<HashSet<String>>>,
    pull_errors: Arc<AsyncMutex<VecDeque<RuntimeError>>>,
    pull_calls: Arc<AsyncMutex<Vec<String>>>,
    pull_delay: Arc<AsyncMutex<Option<std::time::Duration>>>,
}

#[derive(Default)]
struct FakeReplicatedVolumeAccess {
    ready: AtomicBool,
    ready_calls: AtomicUsize,
    guest: parking_lot::Mutex<Option<SavedGuestVolume>>,
    mounted: AtomicBool,
    fail_mount: AtomicBool,
    fail_unmount: AtomicBool,
    mount_path: std::path::PathBuf,
    mount_calls: AtomicUsize,
    unmount_calls: AtomicUsize,
    // Pauses mount and unmount so the test can save a capacity update before they return.
    // The first wait signals that the call started, then the second waits for the update.
    lifecycle_barrier: parking_lot::Mutex<Option<Arc<tokio::sync::Barrier>>>,
}

#[async_trait]
impl super::volumes::ReplicatedVolumeAccess for FakeReplicatedVolumeAccess {
    /// Returns the fake runtime's authoritative local mount path.
    async fn local_mount_paths(&self) -> Result<std::collections::BTreeSet<std::path::PathBuf>> {
        Ok([self.mount_path.clone()].into_iter().collect())
    }

    /// Returns the readiness selected by the test.
    async fn is_ready(&self, _key: ReplicaKey, _required_capacity_bytes: u64) -> Result<bool> {
        self.ready_calls.fetch_add(1, Ordering::AcqRel);
        Ok(self.ready.load(Ordering::Acquire))
    }

    /// Returns whether the fake kernel inventory still contains the mount.
    async fn is_mounted(&self, _key: ReplicaKey) -> Result<bool> {
        Ok(self.mounted.load(Ordering::Acquire))
    }

    /// Keep the guest's drive claim visible to cleanup after its application exits.
    fn guest_claim(&self, _key: ReplicaKey) -> Result<Option<SavedGuestVolume>> {
        Ok(*self.guest.lock())
    }

    /// Records one mount request and returns the fixed test path.
    async fn mount(
        &self,
        _key: ReplicaKey,
        _ownership: FilesystemOwnership,
        _filesystem: crate::volumes::types::ReplicatedVolumeFilesystem,
    ) -> Result<std::path::PathBuf> {
        self.mount_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_mount.load(Ordering::Acquire) {
            anyhow::bail!("test mount failure");
        }
        let barrier = self.lifecycle_barrier.lock().clone();
        if let Some(barrier) = barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        self.mounted.store(true, Ordering::Release);
        Ok(self.mount_path.clone())
    }

    /// Records one unmount request.
    async fn unmount(&self, _key: ReplicaKey) -> Result<()> {
        self.unmount_calls.fetch_add(1, Ordering::AcqRel);
        if self.fail_unmount.load(Ordering::Acquire) {
            anyhow::bail!("test unmount failure");
        }
        let barrier = self.lifecycle_barrier.lock().clone();
        if let Some(barrier) = barrier {
            barrier.wait().await;
            barrier.wait().await;
        }
        self.mounted.store(false, Ordering::Release);
        Ok(())
    }
}

#[async_trait]
impl RuntimeBackend for MockRuntimeBackend {
    /// Simulate Docker retaining physical cards until instance removal succeeds.
    async fn attached_gpu_uuids(&self) -> RuntimeResult<HashSet<String>> {
        if self.gpu_inventory_unavailable.load(Ordering::Acquire) {
            return Err(RuntimeError::Timeout);
        }

        Ok(self.attached_gpus.lock().await.values().cloned().collect())
    }

    /// Records the reserved network plan and creates inspect metadata for staged launch tests.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<String> {
        if let Some(err) = self.create_errors.lock().await.pop_front() {
            return Err(err);
        }

        self.launch_stages.lock().await.push("create");
        self.create_requests.lock().await.push(request.clone());
        let resource_limits = request.resource_limits;
        let volumes = request.attachments;
        self.open_stdin.lock().await.push(request.open_stdin);
        let mut guard = self.created.lock().await;
        let id = format!("container-{}", guard.len());
        guard.push(id.clone());
        self.limits.lock().await.push(resource_limits);
        self.volume_mounts.lock().await.push(volumes);

        let mut inspect = self.inspect.lock().await;
        let response = RuntimeInfo {
            id: id.clone(),
            name: request.name.clone(),
            image: request.image.reference().to_string(),
            status: "created".to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("created".to_string()),
                running: Some(false),
                pid: Some(10_000 + inspect.len() as i64),
                ..Default::default()
            },
            ..Default::default()
        };
        inspect.insert(id.clone(), response.clone());
        inspect.insert(request.name, response);
        Ok(id)
    }

    /// Exposes a synthetic namespace or device while allowing tests to keep the payload stopped.
    async fn prepare_instance(&self, instance_id: &str) -> RuntimeResult<()> {
        self.launch_stages.lock().await.push("prepare");
        if let Some(error) = self.preparation_error.lock().await.clone() {
            return Err(error);
        }

        let mut inspect = self.inspect.lock().await;
        let mut found = false;

        for info in inspect.values_mut() {
            if info.id == instance_id || info.name == instance_id {
                info.status = "Up".to_string();
                info.state.raw_status = Some("running".to_string());
                info.state.running = Some(!self.hold_payload_until_start.load(Ordering::Acquire));
                if info.state.pid.unwrap_or_default() == 0 {
                    info.state.pid = Some(10_000);
                }

                found = true;
            }
        }

        if !found {
            return Err(RuntimeError::NotFound(instance_id.to_string()));
        }

        Ok(())
    }

    /// Releases a staged workload only after the manager has configured all requested networks.
    async fn start_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        self.launch_stages.lock().await.push("start");
        let mut inspect = self.inspect.lock().await;

        for info in inspect.values_mut() {
            if info.id == runtime_id || info.name == runtime_id {
                info.state.running = Some(true);
            }
        }

        Ok(())
    }

    /// Returns a per-network device override or the prepared synthetic namespace.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let targets = self.network_targets.lock().await;

        if !targets.is_empty() {
            return Ok(targets.get(&network_id).cloned());
        }

        drop(targets);

        let info = self.inspect_instance(runtime_id).await?;

        Ok(info
            .state
            .pid
            .filter(|pid| *pid > 0)
            .and_then(|pid| i32::try_from(pid).ok())
            .map(RuntimeAttachmentTarget::NetworkNamespacePid))
    }

    /// Holds guest configuration at a barrier so tests can inspect unpublished attachments.
    async fn configure_instance_networks(
        &self,
        _runtime_id: &str,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        self.launch_stages.lock().await.push("configure");
        self.network_configurations
            .lock()
            .await
            .push(networks.to_vec());
        let barrier = self.network_configuration_barrier.lock().await.take();

        if let Some(barrier) = barrier {
            // The first wait lets the test inspect attachments while configuration
            // is pending. The second waits for the test to release startup.
            barrier.wait().await;
            barrier.wait().await;
        }

        if let Some(error) = self.network_configuration_error.lock().await.clone() {
            return Err(error);
        }

        Ok(())
    }

    async fn stop_instance(
        &self,
        instance_id: &str,
        timeout: Option<std::time::Duration>,
    ) -> RuntimeResult<()> {
        let delay = *self.stop_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.stopped.lock().await.push(instance_id.to_string());
        self.stop_timeouts.lock().await.push(timeout);
        if let Some(message) = self.stop_errors.lock().await.remove(instance_id) {
            return Err(RuntimeError::backend(None, message));
        }
        let mut inspect = self.inspect.lock().await;
        for info in inspect.values_mut() {
            if info.id == instance_id || info.name == instance_id {
                info.status = "Exited".to_string();
                info.state.raw_status = Some("exited".to_string());
                info.state.running = Some(false);
                info.state.pid = Some(0);
            }
        }
        Ok(())
    }

    async fn exec_instance(
        &self,
        instance_id: &str,
        command: &[String],
        timeout: Option<std::time::Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        let delay = *self.exec_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        self.exec_calls
            .lock()
            .await
            .push((instance_id.to_string(), command.to_vec(), timeout));
        if let Some(result) = self.exec_results.lock().await.pop_front() {
            return result;
        }
        Ok(RuntimeExecResult { exit_code: Some(0) })
    }

    async fn restart_instance(
        &self,
        _instance_id: &str,
        _timeout: Option<std::time::Duration>,
    ) -> RuntimeResult<()> {
        Ok(())
    }

    /// Keep a container and its GPU visible when removal fails.
    async fn remove_instance(
        &self,
        instance_id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> RuntimeResult<()> {
        let delay = *self.remove_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if let Some(message) = self.remove_errors.lock().await.remove(instance_id) {
            return Err(RuntimeError::backend(None, message));
        }

        self.attached_gpus.lock().await.remove(instance_id);
        self.removed.lock().await.push(instance_id.to_string());
        self.remove_calls
            .lock()
            .await
            .push((instance_id.to_string(), force, remove_volumes));
        let mut inspect = self.inspect.lock().await;
        inspect.retain(|key, response| key != instance_id && response.id != instance_id);
        Ok(())
    }

    /// Records scopes and supplies controlled inventory for workload reconciliation tests.
    async fn list_instances(&self, scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>> {
        self.list_scopes.lock().await.push(scope);
        Ok(self.listed.lock().await.clone())
    }

    async fn inspect_instance(&self, instance_id: &str) -> RuntimeResult<RuntimeInfo> {
        self.inspect_calls
            .lock()
            .await
            .push(instance_id.to_string());
        let guard = self.inspect.lock().await;
        guard
            .get(instance_id)
            .cloned()
            .ok_or_else(|| RuntimeError::NotFound(instance_id.into()))
    }

    async fn image_present(&self, image: &str) -> RuntimeResult<bool> {
        Ok(self.present_images.lock().await.contains(image))
    }

    async fn pull_image(
        &self,
        image: &str,
        _registry_auth: Option<&crate::runtime::registry_auth::RegistryAuth>,
    ) -> RuntimeResult<()> {
        self.pull_calls.lock().await.push(image.to_string());
        let delay = *self.pull_delay.lock().await;
        if let Some(delay) = delay {
            tokio::time::sleep(delay).await;
        }
        if let Some(err) = self.pull_errors.lock().await.pop_front() {
            return Err(err);
        }
        Ok(())
    }

    async fn stream_instance_logs(
        &self,
        instance_id: &str,
        options: &RuntimeLogsOptions,
        logs_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        self.log_calls
            .lock()
            .await
            .push((instance_id.to_string(), options.clone()));
        if let Some(err) = self.log_errors.lock().await.pop_front() {
            return Err(err);
        }

        let frames = self
            .log_frames
            .lock()
            .await
            .get(instance_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if logs_tx.send(frame).await.is_err() {
                return Ok(());
            }
        }

        Ok(())
    }

    async fn attach_instance(
        &self,
        instance_id: &str,
        options: &RuntimeAttachOptions,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        mut input_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        self.attach_calls
            .lock()
            .await
            .push((instance_id.to_string(), options.clone()));
        if let Some(err) = self.attach_errors.lock().await.pop_front() {
            return Err(err);
        }

        let frames = self
            .attach_frames
            .lock()
            .await
            .get(instance_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if output_tx.send(frame).await.is_err() {
                return Ok(());
            }
        }

        let mut chunks = Vec::new();
        while let Some(chunk) = input_rx.recv().await {
            chunks.push(chunk);
        }
        self.attach_inputs
            .lock()
            .await
            .insert(instance_id.to_string(), chunks);
        Ok(())
    }

    /// Record the selected runtime, input and window changes for local exec assertions.
    async fn exec_instance_stream(
        &self,
        instance_id: &str,
        options: &RuntimeExecOptions,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        mut input_rx: tokio::sync::mpsc::Receiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.exec_stream_calls
            .lock()
            .await
            .push((instance_id.to_string(), options.clone()));

        let frames = self
            .exec_stream_frames
            .lock()
            .await
            .get(instance_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if output_tx.send(frame).await.is_err() {
                return Ok(RuntimeExecResult { exit_code: None });
            }
        }

        let mut chunks = Vec::new();
        while let Some(chunk) = input_rx.recv().await {
            chunks.push(chunk);
        }
        self.exec_stream_inputs
            .lock()
            .await
            .insert(instance_id.to_string(), chunks);

        if let Some(result) = self.exec_stream_results.lock().await.pop_front() {
            return result;
        }

        Ok(RuntimeExecResult { exit_code: Some(0) })
    }

    /// Allows tests to distinguish backend operations even when execution selectors match.
    fn capabilities(&self) -> RuntimeCapabilities {
        self.capabilities.unwrap_or(RuntimeCapabilities {
            exec: true,
            interactive_exec: true,
            logs: true,
            attach: true,
            lifecycle_events: false,
        })
    }

    fn advertised_support(&self) -> RuntimeSupportProfile {
        RuntimeSupportProfile::from_exact_contracts(
            [
                RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None),
                RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Sandboxed, None),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some("oci-default"),
                ),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some("nono-default"),
                ),
            ],
            self.capabilities()
                .feature_flags()
                .into_iter()
                .chain(
                    crate::runtime::support::OCI_EXECUTION_FEATURES
                        .iter()
                        .map(|feature| (*feature).to_owned()),
                )
                .chain(["sandbox-policy".to_owned()]),
        )
    }
}

/// Runtime operations must select the backend that can satisfy the workload's startup features.
#[tokio::test]
async fn workload_runtime_operations_keep_required_features() {
    let (mut manager, _scheduler, _backend, _registry) = setup_manager().await;
    let logs = Arc::new(MockRuntimeBackend {
        capabilities: Some(RuntimeCapabilities {
            logs: true,
            ..Default::default()
        }),
        ..Default::default()
    });
    let exec = Arc::new(MockRuntimeBackend {
        capabilities: Some(RuntimeCapabilities {
            exec: true,
            ..Default::default()
        }),
        ..Default::default()
    });
    manager.runtime.runtime_set = RuntimeSet::new([
        ("logs", logs as Arc<dyn RuntimeBackend + Send + Sync>),
        ("exec", exec as Arc<dyn RuntimeBackend + Send + Sync>),
    ])
    .unwrap();
    let mut spec = test_task_spec(&manager, "requires-exec");
    spec.pre_stop_command = Some(vec!["shutdown".to_string()]);

    let runtime = manager.named_runtime_ref_for_spec(&spec).unwrap();
    let capabilities = manager.workload_runtime_capabilities(&spec).unwrap();

    assert_eq!(runtime.backend_kind, "exec");
    assert!(capabilities.exec);
    assert!(!capabilities.logs);
}

#[allow(clippy::too_many_arguments)]
fn runtime_info_with_state(
    id: &str,
    name: &str,
    image: &str,
    status: &str,
    raw_status: &str,
    running: bool,
    pid: i64,
    exit_code: Option<i32>,
    error: Option<&str>,
) -> RuntimeInfo {
    let labels = name
        .strip_prefix("mantissa-")
        .and_then(|suffix| Uuid::parse_str(suffix).ok())
        .map(|workload_id| {
            HashMap::from([("mantissa.workload_id".to_string(), workload_id.to_string())])
        })
        .unwrap_or_default();
    RuntimeInfo {
        id: id.to_string(),
        name: name.to_string(),
        image: image.to_string(),
        labels,
        status: status.to_string(),
        state: RuntimeStateInfo {
            raw_status: Some(raw_status.to_string()),
            running: Some(running),
            pid: Some(pid),
            exit_code,
            error: error.map(str::to_string),
        },
        ..Default::default()
    }
}

fn running_runtime_info(id: &str, name: &str, image: &str) -> RuntimeInfo {
    runtime_info_with_state(id, name, image, "Up", "running", true, 1000, None, None)
}

#[derive(Default)]
struct FakeAttachmentProvisioner {
    attachments: AsyncMutex<HashSet<Uuid>>,
}

#[async_trait]
impl AttachmentProvisionerApi for FakeAttachmentProvisioner {
    async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        let guard = self.attachments.lock().await;
        Ok(guard.contains(&attachment_id))
    }

    /// Tracks the kernel link by the same attachment ID used during rollback.
    async fn ensure_attachment(&self, request: &AttachmentProvisioningRequest<'_>) -> Result<()> {
        let mut guard = self.attachments.lock().await;
        guard.insert(request.network.attachment_id);
        Ok(())
    }

    async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        let mut guard = self.attachments.lock().await;
        guard.remove(&attachment_id);
        Ok(())
    }

    async fn ensure_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<bool> {
        Ok(true)
    }

    async fn remove_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<()> {
        Ok(())
    }

    async fn ensure_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<bool> {
        Ok(true)
    }

    async fn remove_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<()> {
        Ok(())
    }

    async fn list_remote_fdb(&self, _vxlan_name: &str) -> Result<Vec<(String, std::net::IpAddr)>> {
        Ok(Vec::new())
    }
}

#[derive(Default)]
struct FlakyAttachmentProvisioner {
    attachments: AsyncMutex<HashSet<Uuid>>,
    fail_next: AsyncMutex<bool>,
}

#[async_trait]
impl AttachmentProvisionerApi for FlakyAttachmentProvisioner {
    async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        let guard = self.attachments.lock().await;
        Ok(guard.contains(&attachment_id))
    }

    /// Records a recreated link so repair can observe it on the next pass.
    async fn ensure_attachment(&self, request: &AttachmentProvisioningRequest<'_>) -> Result<()> {
        let mut guard = self.attachments.lock().await;
        guard.insert(request.network.attachment_id);
        Ok(())
    }

    async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        let mut flag = self.fail_next.lock().await;
        if *flag {
            *flag = false;
            return Err(anyhow!("synthetic teardown failure"));
        }
        drop(flag);

        let mut guard = self.attachments.lock().await;
        guard.remove(&attachment_id);
        Ok(())
    }

    async fn ensure_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<bool> {
        Ok(true)
    }

    async fn remove_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<()> {
        Ok(())
    }

    async fn ensure_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<bool> {
        Ok(true)
    }

    async fn remove_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<()> {
        Ok(())
    }

    async fn list_remote_fdb(&self, _vxlan_name: &str) -> Result<Vec<(String, std::net::IpAddr)>> {
        Ok(Vec::new())
    }
}

struct RetryingAttachmentProvisioner {
    attachments: AsyncMutex<HashSet<Uuid>>,
    fail_remaining: AsyncMutex<usize>,
    ensure_calls: AsyncMutex<Vec<RuntimeAttachmentTarget>>,
}

impl RetryingAttachmentProvisioner {
    fn new(failures: usize) -> Self {
        Self {
            attachments: AsyncMutex::new(HashSet::new()),
            fail_remaining: AsyncMutex::new(failures),
            ensure_calls: AsyncMutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl AttachmentProvisionerApi for RetryingAttachmentProvisioner {
    async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        let guard = self.attachments.lock().await;
        Ok(guard.contains(&attachment_id))
    }

    /// Records the link after the injected failure count has been exhausted.
    async fn ensure_attachment(&self, request: &AttachmentProvisioningRequest<'_>) -> Result<()> {
        self.ensure_calls
            .lock()
            .await
            .push(request.attachment_target.clone());
        let mut remaining = self.fail_remaining.lock().await;
        if *remaining > 0 {
            *remaining -= 1;
            let attachment_target = format!("{:?}", request.attachment_target);
            return Err(anyhow!(
                "failed to move mntc-test to attachment target {attachment_target}\n\nCaused by:\n    Received a netlink error message No such process (os error 3)"
            ));
        }
        drop(remaining);

        let mut guard = self.attachments.lock().await;
        guard.insert(request.network.attachment_id);
        Ok(())
    }

    async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        let mut guard = self.attachments.lock().await;
        guard.remove(&attachment_id);
        Ok(())
    }

    async fn ensure_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<bool> {
        Ok(true)
    }

    async fn remove_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<()> {
        Ok(())
    }

    async fn ensure_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<bool> {
        Ok(true)
    }

    async fn remove_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<()> {
        Ok(())
    }

    async fn list_remote_fdb(&self, _vxlan_name: &str) -> Result<Vec<(String, std::net::IpAddr)>> {
        Ok(Vec::new())
    }
}

struct BlockingAttachmentProvisioner {
    attachments: AsyncMutex<HashSet<Uuid>>,
    entered_count: AtomicUsize,
    release_ready: AtomicBool,
    entered: Notify,
    release: Notify,
}

impl Default for BlockingAttachmentProvisioner {
    fn default() -> Self {
        Self {
            attachments: AsyncMutex::new(HashSet::new()),
            entered_count: AtomicUsize::new(0),
            release_ready: AtomicBool::new(false),
            entered: Notify::new(),
            release: Notify::new(),
        }
    }
}

impl BlockingAttachmentProvisioner {
    async fn wait_for_first_attempt(&self) {
        while self.entered_count.load(Ordering::SeqCst) == 0 {
            self.entered.notified().await;
        }
    }

    fn release_first_attempt(&self) {
        self.release_ready.store(true, Ordering::SeqCst);
        self.release.notify_waiters();
    }
}

#[async_trait]
impl AttachmentProvisionerApi for BlockingAttachmentProvisioner {
    async fn attachment_exists(&self, attachment_id: Uuid) -> Result<bool> {
        let guard = self.attachments.lock().await;
        Ok(guard.contains(&attachment_id))
    }

    /// Holds provisioning at the test barrier to expose launch ordering.
    async fn ensure_attachment(&self, request: &AttachmentProvisioningRequest<'_>) -> Result<()> {
        if self.entered_count.fetch_add(1, Ordering::SeqCst) == 0 {
            self.entered.notify_waiters();
            while !self.release_ready.load(Ordering::SeqCst) {
                self.release.notified().await;
            }
        }

        let mut guard = self.attachments.lock().await;
        guard.insert(request.network.attachment_id);
        Ok(())
    }

    async fn teardown_attachment(&self, attachment_id: Uuid) -> Result<()> {
        let mut guard = self.attachments.lock().await;
        guard.remove(&attachment_id);
        Ok(())
    }

    async fn ensure_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<bool> {
        Ok(true)
    }

    async fn remove_remote_fdb(
        &self,
        _vxlan_name: &str,
        _mac: &str,
        _dst: std::net::IpAddr,
    ) -> Result<()> {
        Ok(())
    }

    async fn ensure_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<bool> {
        Ok(true)
    }

    async fn remove_flood_entry(&self, _vxlan_name: &str, _dst: std::net::IpAddr) -> Result<()> {
        Ok(())
    }

    async fn list_remote_fdb(&self, _vxlan_name: &str) -> Result<Vec<(String, std::net::IpAddr)>> {
        Ok(Vec::new())
    }
}

fn temp_db(prefix: &str) -> (Arc<mantissa_store::database::Database>, tempfile::TempDir) {
    let dir = tempdir().expect("tempdir");
    let path = dir.path().join(format!("{prefix}-{}.redb", Uuid::new_v4()));
    let db = Arc::new(mantissa_store::database::Database::create(path).expect("create db"));
    (db, dir)
}

async fn setup_manager() -> (
    WorkloadManager,
    Rc<Scheduler>,
    Arc<MockRuntimeBackend>,
    NetworkRegistry,
) {
    setup_manager_with_forwarding(None, None).await
}

const TEST_VM_GPU: &str = "vfio:0000:01:00.0";

/// Give a saved VM task a single slot and GPU, both initially free, so tests
/// can exercise recovery and release independently of host hardware.
async fn saved_gpu_task(manager: &WorkloadManager) -> Result<(WorkloadSpec, u64)> {
    use crate::scheduler::GpuDeviceSpec;

    let initial = manager
        .core
        .scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(1000, 64 << 20))],
            [GpuDeviceSpec::new(
                TEST_VM_GPU,
                0,
                None,
                None,
                "VFIO GPU",
                0,
            )],
        )
        .await?;

    let mut task = test_task_spec(manager, "saved-vm");
    task.execution_platform = ExecutionPlatform::MicroVm;
    task.slot_ids = vec![1];
    task.gpu.count = 1;
    task.gpu_device_ids = vec![TEST_VM_GPU.into()];

    Ok((task, initial.version))
}

/// Recovery must recheck the hardware behind a saved ID before reserving any slots.
#[tokio::test]
async fn recovered_gpu_task_rejects_an_unverified_model() -> Result<()> {
    let (manager, scheduler, _runtime, _networks) = setup_manager().await;
    let (mut task, version) = saved_gpu_task(&manager).await?;
    task.gpu.model = "H100".into();

    let error = manager
        .ensure_task_reservations(&task)
        .await
        .expect_err("unknown GPU model");
    assert!(error.to_string().contains("no longer meets"), "{error}");
    assert_eq!(scheduler.snapshot().await?.unwrap().version, version);
    Ok(())
}

/// Recovery must acquire the saved GPU and slots together, even after a
/// different task has temporarily reserved the GPU.
#[tokio::test]
async fn recovered_task_requires_its_exact_gpu_before_reclaiming_slots() -> Result<()> {
    use crate::scheduler::{GpuDeviceState, GpuReservationRequest};

    let (manager, scheduler, _runtime, _networks) = setup_manager().await;
    let (mut task, version) = saved_gpu_task(&manager).await?;
    task.admission_group_id = Some(Uuid::new_v4());
    let busy = scheduler
        .reserve_resources(
            version,
            Vec::new(),
            vec![GpuReservationRequest {
                device_id: TEST_VM_GPU.into(),
                owner: manager.local_node_id,
                task_id: Some(Uuid::new_v4()),
                group_id: None,
            }],
        )
        .await
        .expect("reserve the GPU for a different task");

    let error = manager.ensure_task_reservations(&task).await.unwrap_err();
    assert!(error.to_string().contains(TEST_VM_GPU));
    assert_eq!(scheduler.snapshot().await?.as_ref(), Some(&busy));

    let available = scheduler
        .free_resources(busy.version, Vec::new(), vec![TEST_VM_GPU.into()])
        .await
        .expect("release the other task's GPU");
    manager.ensure_task_reservations(&task).await?;
    manager.ensure_task_reservations(&task).await?;

    let recovered = scheduler.snapshot().await?.expect("initialized scheduler");
    assert_eq!(recovered.version, available.version + 1);
    assert!(matches!(
        &recovered.slots[0].state,
        SlotState::Reserved(owner) if owner.task_id == Some(task.id)
    ));
    assert!(matches!(
        &recovered.gpu_devices[0].state,
        GpuDeviceState::Reserved(owner)
            if owner.task_id == Some(task.id) && owner.group_id == task.admission_group_id
    ));

    Ok(())
}

/// A delayed remote failure must never release the local slot and GPU
/// that a different task has since reserved.
#[tokio::test]
async fn stale_batch_rollback_preserves_reassigned_gpu_and_slot() -> Result<()> {
    use crate::scheduler::GpuDeviceState;

    let (manager, scheduler, _runtime, _networks) = setup_manager().await;
    let (task, _) = saved_gpu_task(&manager).await?;
    manager.ensure_task_reservations(&task).await?;
    let reserved = scheduler.snapshot().await?;

    let rollback = |id| ReservedResources {
        slots: HashMap::from([(1, id)]),
        gpus: HashMap::from([(TEST_VM_GPU.to_owned(), id)]),
    };
    manager
        .release_local_resources(&rollback(Uuid::new_v4()))
        .await;
    assert_eq!(scheduler.snapshot().await?, reserved);

    manager.release_local_resources(&rollback(task.id)).await;
    let released = scheduler.snapshot().await?.expect("initialized scheduler");
    assert_eq!(released.slots[0].state, SlotState::Free);
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);

    Ok(())
}

/// A deleted task cannot release a surviving VM's resources. Once the VM
/// is gone, even a retained exit record must allow another task to use the GPU.
#[tokio::test]
async fn runtime_ownership_survives_workload_slot_reconciliation() -> Result<()> {
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use crate::scheduler::GpuDeviceState;
    use std::collections::BTreeMap;

    let (mut manager, scheduler, _runtime, _networks) = setup_manager().await;
    let backend = Arc::new(InMemoryRuntimeBackend::default());
    let runtimes = RuntimeSet::singleton("in-memory", backend.clone());
    manager.runtime.runtime_set = runtimes.clone();
    scheduler.set_runtime_set(runtimes);

    let (mut task, _) = saved_gpu_task(&manager).await?;
    manager.ensure_task_reservations(&task).await?;
    let reserved = scheduler.snapshot().await?;
    backend.set_owned_slots(BTreeMap::from([(1, task.id)]));
    backend.set_owned_gpus(BTreeMap::from([(TEST_VM_GPU.into(), task.id)]));

    manager.cleanup_orphaned_slots().await;
    manager.reconcile_local_slot_reservations().await?;
    assert_eq!(
        scheduler.snapshot().await?,
        reserved,
        "workload repair freed a VM's capacity"
    );

    task.state = WorkloadPhase::Exited(0);
    task.slot_ids.clear();
    manager.persist_spec(&task).await?;
    manager.cleanup_orphaned_slots().await;
    assert_eq!(
        scheduler.snapshot().await?,
        reserved,
        "a terminal row released a live VM's GPU"
    );

    backend.set_owned_slots(BTreeMap::new());
    backend.set_owned_gpus(BTreeMap::new());
    manager.cleanup_orphaned_slots().await;

    let released = scheduler.snapshot().await?.expect("initialized scheduler");
    assert_eq!(released.slots[0].state, SlotState::Free);
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);

    Ok(())
}

/// A failed Docker launch can leave a running container behind. Neither
/// orphan cleanup nor group cancellation may hand its GPU to another task.
#[tokio::test]
async fn docker_gpu_stays_reserved_until_failed_launch_cleanup_succeeds() -> Result<()> {
    use crate::scheduler::{GpuDeviceSpec, GpuDeviceState};

    let (manager, scheduler, docker, _networks) = setup_manager().await;
    let runtimes = &manager.runtime.runtime_set;
    scheduler.set_runtime_set(runtimes.clone());
    let uuid = format!("GPU-{}", Uuid::new_v4());
    let gpu = GpuDeviceSpec::new("0", 1, Some(uuid.clone()), None, "A10", 24 << 30);
    scheduler
        .init_resources([SlotSpec::new(1, SlotCapacity::new(1000, 64 << 20))], [gpu])
        .await?;

    let group = Uuid::new_v4();
    let mut task = test_task_spec(&manager, "failed-gpu-launch");
    task.admission_group_id = Some(group);
    task.slot_ids = vec![1];
    task.gpu.count = 1;
    task.gpu_device_ids = vec!["0".into()];
    manager.ensure_task_reservations(&task).await?;
    let reserved = scheduler
        .snapshot()
        .await?
        .expect("reserved GPU")
        .gpu_devices;

    let launch = runtimes.begin_gpu_launch(&task.gpu_device_ids).await?;
    let cancelled = scheduler
        .abort_task_lease_group(manager.local_node_id, group)
        .await?;
    assert_eq!(
        cancelled.gpu_devices, reserved,
        "released during Docker create"
    );

    let id = "live-container";
    let instance = RuntimeInstanceRef::new("mock", id);
    let name = format!("mantissa-{}", task.id);
    docker
        .listed
        .lock()
        .await
        .push(running_runtime_info(id, &name, &task.image));
    docker.attached_gpus.lock().await.insert(id.into(), uuid);

    docker
        .stop_errors
        .lock()
        .await
        .insert(id.into(), "stop failed".into());
    docker
        .remove_errors
        .lock()
        .await
        .insert(id.into(), "remove failed".into());

    manager
        .rollback_instance_launch(&instance, "failed startup")
        .await;
    drop(launch);

    task.state = WorkloadPhase::Failed;
    manager.persist_spec(&task).await?;
    manager.cleanup_orphaned_slots().await;
    let cancelled = scheduler
        .abort_task_lease_group(manager.local_node_id, group)
        .await?;
    assert_eq!(
        cancelled.gpu_devices, reserved,
        "released a live container's GPU"
    );

    manager.reconcile_local_runtime_inventory().await?;
    manager.reconcile_local_slot_reservations().await?;

    let released = scheduler.snapshot().await?.expect("scheduler snapshot");
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);
    assert_eq!(*docker.removed.lock().await, [id]);

    Ok(())
}

/// A live Docker container must block only its own GPU during cleanup.
/// Repeating the same pass must leave the scheduler version unchanged.
#[tokio::test]
async fn docker_cleanup_releases_unrelated_resources() -> Result<()> {
    use crate::scheduler::{GpuDeviceSpec, GpuDeviceState};

    let (manager, scheduler, docker, _) = setup_manager().await;
    scheduler.set_runtime_set(manager.runtime.runtime_set.clone());
    let busy_uuid = format!("GPU-{}", Uuid::new_v4());
    let idle_uuid = format!("GPU-{}", Uuid::new_v4());
    let gpus = [
        GpuDeviceSpec::new("0", 0, Some(busy_uuid.clone()), None, "A10", 24 << 30),
        GpuDeviceSpec::new("1", 1, Some(idle_uuid), None, "A10", 24 << 30),
    ];
    let slots = [1, 2].map(|id| SlotSpec::new(id, SlotCapacity::new(1000, 64 << 20)));
    scheduler.init_resources(slots, gpus).await?;
    docker
        .attached_gpus
        .lock()
        .await
        .insert("live".into(), busy_uuid);

    let mut live = test_task_spec(&manager, "failed-launch");
    live.slot_ids = vec![1];
    live.gpu.count = 1;
    live.gpu_device_ids = vec!["0".into()];
    manager.ensure_task_reservations(&live).await?;

    let mut idle = test_task_spec(&manager, "stopped");
    idle.slot_ids = vec![2];
    idle.gpu.count = 1;
    idle.gpu_device_ids = vec!["1".into()];
    manager.ensure_task_reservations(&idle).await?;

    let before = scheduler.snapshot().await?.expect("reserved resources");
    let explicit = scheduler
        .free_resources(before.version, vec![2], vec!["0".into(), "1".into()])
        .await;
    assert!(matches!(explicit, Err(SchedulerError::RuntimeOwnership(_))));
    assert_eq!(scheduler.snapshot().await?.as_ref(), Some(&before));

    let batch = super::reservation::ReservedResources {
        slots: HashMap::from([(1, live.id), (2, idle.id)]),
        gpus: HashMap::from([("0".into(), live.id), ("1".into(), idle.id)]),
    };
    docker
        .gpu_inventory_unavailable
        .store(true, Ordering::Release);
    manager.release_local_resources(&batch).await;

    let pending = scheduler
        .snapshot()
        .await?
        .expect("scheduler during outage");
    assert_eq!(pending.gpu_devices, before.gpu_devices);
    assert!(
        pending
            .slots
            .iter()
            .all(|slot| slot.state == SlotState::Free)
    );

    docker
        .gpu_inventory_unavailable
        .store(false, Ordering::Release);
    manager.cleanup_orphaned_slots().await;
    let cleaned = scheduler
        .snapshot()
        .await?
        .expect("scheduler after cleanup");
    assert_eq!(cleaned.gpu_devices[0], before.gpu_devices[0]);
    assert_eq!(cleaned.gpu_devices[1].state, GpuDeviceState::Free);
    assert_eq!(cleaned.slots, pending.slots);

    manager.ensure_task_reservations(&idle).await?;
    manager.reconcile_local_slot_reservations().await?;
    let repaired = scheduler.snapshot().await?.expect("scheduler after repair");
    assert_eq!(repaired.gpu_devices, cleaned.gpu_devices);
    assert_eq!(repaired.slots, cleaned.slots);

    manager.reconcile_local_slot_reservations().await?;
    assert_eq!(scheduler.snapshot().await?, Some(repaired));

    Ok(())
}

/// Recover a check abandoned before Docker start without touching another
/// worker's check or treating the running helper as the workload.
#[tokio::test]
async fn docker_repair_retries_abandoned_sandbox_checks() -> Result<()> {
    use crate::scheduler::{GpuDeviceSpec, GpuDeviceState};

    let (mut manager, scheduler, docker, _) = setup_manager().await;
    manager.runtime.runtime_set = RuntimeSet::singleton("docker", docker.clone());
    scheduler.set_runtime_set(manager.runtime.runtime_set.clone());
    let uuid = format!("GPU-{}", Uuid::new_v4());
    let gpu = GpuDeviceSpec::new("0", 0, Some(uuid.clone()), None, "A10", 24 << 30);
    let slot = SlotSpec::new(1, SlotCapacity::new(1000, 64 << 20));
    scheduler.init_resources([slot], [gpu]).await?;

    let mut task = test_task_spec(&manager, "interrupted-launch");
    task.slot_ids = vec![1];
    task.gpu.count = 1;
    task.gpu_device_ids = vec!["0".into()];
    manager.ensure_task_reservations(&task).await?;
    docker
        .attached_gpus
        .lock()
        .await
        .insert("local".into(), uuid);

    let check = |id: &str, node: Uuid| {
        let name = format!("mantissa-sandbox-check-{node}-{}", Uuid::new_v4());
        let mut info = running_runtime_info(id, &name, &task.image);
        info.labels
            .insert("mantissa.workload_id".into(), task.id.to_string());
        info.labels
            .insert("mantissa.sandbox.check".into(), "true".into());
        info
    };
    let mut local = check("local", manager.local_node_id);
    local.state.raw_status = Some("created".into());
    local.status = "Created".into();
    local.state.running = Some(false);
    let foreign = check("foreign", Uuid::new_v4());
    let mut inherited = check("inherited", manager.local_node_id);
    inherited.name = "unrelated-container".into();
    docker
        .listed
        .lock()
        .await
        .extend([local, foreign, inherited]);

    let launch = manager
        .try_begin_reconcile(task.id)
        .await
        .expect("claim launch");
    manager.reconcile_local_runtime_inventory().await?;
    assert!(
        docker.removed.lock().await.is_empty(),
        "removed an active check"
    );
    drop(launch);

    docker
        .remove_errors
        .lock()
        .await
        .insert("local".into(), "busy".into());
    manager.reconcile_local_runtime_inventory().await?;
    manager.reconcile_local_slot_reservations().await?;
    let held = scheduler
        .snapshot()
        .await?
        .expect("scheduler after failed removal");
    assert!(matches!(
        held.gpu_devices[0].state,
        GpuDeviceState::Reserved(_)
    ));
    assert!(docker.removed.lock().await.is_empty());

    manager.reconcile_local_runtime_inventory().await?;
    manager.reconcile_local_slot_reservations().await?;
    let released = scheduler.snapshot().await?.expect("scheduler after retry");
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);
    assert_eq!(
        *docker.remove_calls.lock().await,
        [("local".into(), true, true)]
    );

    Ok(())
}

/// Persists one admission group record for tests that exercise crash recovery gates.
async fn persist_test_admission_group(
    manager: &WorkloadManager,
    group_id: Uuid,
    phase: WorkloadAdmissionGroupPhase,
    workload_ids: Vec<Uuid>,
    target_node_ids: Vec<Uuid>,
    lease_expires_at_unix_ms: u64,
) -> WorkloadAdmissionGroupRecord {
    let now = Utc::now().to_rfc3339();
    let record = WorkloadAdmissionGroupRecord {
        id: group_id,
        scope_id: Uuid::new_v4(),
        coordinator_node_id: manager.local_node_id,
        target_node_ids,
        workload_count: workload_ids.len() as u64,
        workload_ids,
        lease_expires_at_unix_ms,
        phase,
        reason: None,
        created_at: now.clone(),
        updated_at: now,
    };
    manager
        .persist_admission_group_record(&record, None)
        .await
        .expect("persist test admission group");
    record
}

/// Builds a workload manager with optional forwarding and attachment test doubles.
async fn setup_manager_with_forwarding(
    forwarding_events: Option<mpsc::UnboundedSender<ForwardingEvent>>,
    attachment_override: Option<Arc<dyn AttachmentProvisionerApi>>,
) -> (
    WorkloadManager,
    Rc<Scheduler>,
    Arc<MockRuntimeBackend>,
    NetworkRegistry,
) {
    setup_manager_with_workload_database(forwarding_events, attachment_override, None).await
}

/// Allows storage failure tests to modify workload rows without affecting the other domain stores.
async fn setup_manager_with_workload_database(
    forwarding_events: Option<mpsc::UnboundedSender<ForwardingEvent>>,
    attachment_override: Option<Arc<dyn AttachmentProvisionerApi>>,
    workload_database: Option<Arc<mantissa_store::database::Database>>,
) -> (
    WorkloadManager,
    Rc<Scheduler>,
    Arc<MockRuntimeBackend>,
    NetworkRegistry,
) {
    let actor = Uuid::new_v4();
    let (scheduler_db, _dir) = temp_db("scheduler");
    let scheduler_store =
        open_scheduler_store(scheduler_db.clone(), actor).expect("open scheduler store");
    scheduler_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild scheduler store");
    let scheduler_digest_store =
        open_scheduler_digest_store(scheduler_db.clone(), actor).expect("open scheduler digests");
    scheduler_digest_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild scheduler digest store");

    let (registry_db, _reg_dir) = temp_db("registry");
    let peers_store = open_peers_store(registry_db.clone(), actor).expect("open peers store");
    peers_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild peers store");

    let noise_keys = Arc::new(NoiseKeys::from_private_bytes([0x11; 32]));
    let session_store =
        LocalSessionStore::open(registry_db.clone(), noise_keys.as_ref()).expect("open sessions");

    let (task_db, _task_dir) = match workload_database {
        Some(database) => (database, None),
        None => {
            let (database, directory) = temp_db("tasks");
            (database, Some(directory))
        }
    };
    let workload_store = open_workload_store(task_db.clone(), actor).expect("open workload store");
    workload_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild workload store");
    let (service_db, _service_dir) = temp_db("services");
    let service_store = open_service_store(service_db.clone(), actor).expect("open service store");
    service_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild service store");
    let service_registry = ServiceRegistry::new(service_store);

    let (network_db, _network_dir) = temp_db("networks");
    let network_spec_store =
        open_network_spec_store(network_db.clone(), actor).expect("open network spec store");
    network_spec_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network spec store");

    let network_peer_store =
        open_network_peer_store(network_db.clone(), actor).expect("open network peer store");
    network_peer_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network peer store");

    let network_attachment_store = open_network_attachment_store(network_db.clone(), actor)
        .expect("open network attachment store");
    network_attachment_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network attachment store");

    let (secret_db, _secret_dir) = temp_db("secrets");
    let secret_store = open_secret_store(secret_db.clone(), actor).expect("open secret store");
    secret_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild secret store");
    let secret_registry = SecretRegistry::new(secret_store);
    let (volume_db, _volume_dir) = temp_db("volumes");
    let volume_spec_store =
        open_volume_spec_store(volume_db.clone(), actor).expect("open volume spec store");
    volume_spec_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume spec store");
    let volume_node_store =
        open_volume_node_store(volume_db.clone(), actor).expect("open volume node store");
    volume_node_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume node store");
    let volume_plan_store = open_replicated_volume_plan_store(volume_db.clone(), actor)
        .expect("open volume plan store");
    volume_plan_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume plan store");
    let volume_group_status_store =
        open_replicated_volume_group_status_store(volume_db.clone(), actor)
            .expect("open volume group status store");
    volume_group_status_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume group status store");
    let volume_capacity_store = open_replicated_volume_capacity_request_store(volume_db, actor)
        .expect("open volume capacity store");
    volume_capacity_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume capacity store");
    let volume_registry = VolumeRegistry::new(
        volume_spec_store,
        volume_node_store,
        volume_plan_store,
        volume_group_status_store,
        volume_capacity_store,
    );
    let (master_db, _master_dir) = temp_db("master");
    let master_envelope_provider = Arc::new(
        crate::secrets::master_key::envelope::PassphraseProvider::for_test()
            .expect("master envelope provider"),
    );
    let master_store = SecretMasterStore::new(master_db.clone(), master_envelope_provider)
        .expect("open master store");
    let master_record = master_store
        .ensure_current()
        .expect("ensure master key record");
    let secret_keyring = Arc::new(RwLock::new(SecretKeyring::new(
        master_store.clone(),
        master_record,
    )));

    let (tx, rx) = bounded(64);
    let mock_cm = Arc::new(MockRuntimeBackend::default());
    let signing_key = SigningKey::try_from(&[7u8; 32][..]).expect("signing key");
    let registry = Registry::new(
        peers_store.clone(),
        session_store,
        signing_key,
        noise_keys.clone(),
        actor,
        HealthMonitor::new(actor),
        crate::cluster::ClusterViewState::legacy_default(),
    );

    let scheduler = Rc::new(
        Scheduler::new(scheduler_store.clone(), registry.clone(), actor).expect("create scheduler"),
    );
    scheduler.set_digest_registry(SchedulerDigestRegistry::new(scheduler_digest_store));

    let network_registry = NetworkRegistry::new(
        network_spec_store,
        network_peer_store,
        network_attachment_store,
        open_network_address_store(network_db.clone(), actor).expect("open address claims"),
        network_db,
    )
    .expect("restore local network state");

    let attachment = attachment_override.unwrap_or_else(|| {
        Arc::new(FakeAttachmentProvisioner::default()) as Arc<dyn AttachmentProvisionerApi>
    });
    let local_volume_root =
        std::env::temp_dir().join(format!("mantissa-task-manager-volumes-{actor}"));
    std::fs::create_dir_all(&local_volume_root).expect("create local volume root");

    let agent_store = crate::store::replicated::agents::open_agent_store(task_db.clone(), actor)
        .expect("open agent store");
    let manager = WorkloadManager::new(WorkloadManagerConfig {
        agents: crate::agents::AgentRegistry::new(agent_store, actor),
        images: Some(crate::images::ImageService::test_images()),
        store: workload_store,
        database: task_db,
        tx,
        rx,
        local_node_id: actor,
        local_node_name: "local-node".to_string(),
        scheduler: scheduler.clone(),
        runtime_set: RuntimeSet::singleton("mock", mock_cm.clone()),
        registry,
        service_registry,
        network_registry: network_registry.clone(),
        network_controller: None,
        volume_registry,
        replicated_volume_runtime: None,
        secret_registry,
        secret_keyring: secret_keyring.clone(),
        forwarding_events,
        attachment_override: Some(attachment),
        runtime_config: None,
        local_volume_root,
        enforce_local_volume_capacity: false,
    });

    (manager, scheduler, mock_cm, network_registry)
}

/// Launch uses the stored policy even when the process environment asks for more access.
#[tokio::test]
async fn local_agent_launch_preserves_typed_sandbox_policy() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;
    let task_id = Uuid::new_v4();
    let command = vec!["sh".to_string(), "-lc".to_string(), "pwd".to_string()];
    let gpu_device_ids = Vec::new();
    let env = [crate::workload::model::WorkloadEnvironmentVariable {
        name: AGENT_ALLOW_NETWORK_ENV_VAR.to_string(),
        value: Some("true".to_string()),
        secret: None,
    }];
    let policy = crate::runtime::types::RuntimeSandboxPolicy {
        working_directory: Some("/workspace".into()),
        filesystem: vec![crate::runtime::types::RuntimeSandboxPathRule::directory(
            "/workspace",
            RuntimeSandboxAccessMode::Read,
        )],
        network: RuntimeSandboxNetworkMode::Blocked,
    };
    let owner = WorkloadOwner::AgentRun(WorkloadAgentRunMetadata::new(
        Uuid::new_v4(),
        "demo-session",
        Uuid::new_v4(),
    ));

    manager
        .launch_task_instance(&super::launch::InstanceLaunchRequest {
            deadline: Default::default(),
            selected_runtime: None,
            boot: None,
            task_epoch: 1,
            launch_attempt: 1,
            slot_ids: &[],
            sandbox_policy: Some(&policy),
            execution_assignment: None,
            task_id,
            task_name: "demo-agent",
            instance_name: "mantissa-demo-agent",
            image: &"ghcr.io/mantissa/demo-agent:latest".to_string().into(),
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: IsolationMode::Sandboxed,
            isolation_profile: Some("nono-default"),
            required_features: &[],
            command: &command,
            tty: false,
            cpu_millis: 250,
            memory_bytes: 128 * 1024 * 1024,
            gpu: &Default::default(),
            gpu_device_ids: &gpu_device_ids,
            env: &env,
            secret_files: &[],
            volume_mounts: &[],
            networks: &[],
            ports: &[],
            owner: Some(&owner),
        })
        .await
        .expect("launch agent task");

    let create_request = mock_cm
        .create_requests
        .lock()
        .await
        .last()
        .cloned()
        .expect("captured runtime create request");
    assert_eq!(create_request.sandbox_policy, Some(policy));
}

/// Ensures task-manager teardown always removes node-scoped secret staging directories.
#[tokio::test]
async fn workload_manager_drop_cleans_secret_runtime_root() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let runtime_root = manager.secrets.secret_runtime_root.clone();
    std::fs::create_dir_all(runtime_root.join("leftover")).expect("create staged marker");
    assert!(
        runtime_root.exists(),
        "expected secret runtime root to exist before drop"
    );

    drop(manager);

    assert!(
        !runtime_root.exists(),
        "task manager drop should remove secret runtime root {}",
        runtime_root.display()
    );
}

#[tokio::test]
async fn load_spec_cache_refreshes_after_store_change() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let mut spec = test_task_spec(&manager, "cache-refresh");

    manager
        .persist_spec(&spec)
        .await
        .expect("persist initial spec");

    let loaded = manager.load_spec(spec.id).await.expect("load initial spec");
    assert!(
        matches!(loaded.state, WorkloadPhase::Pending),
        "initial cached load should reflect the pending state"
    );

    let cached_clock = manager
        .local_state
        .workload_spec_cache
        .lock()
        .get(&spec.id)
        .map(|entry| entry.change_clock)
        .expect("cache entry after first load");
    assert_eq!(
        cached_clock,
        manager.core.store.change_clock(),
        "cache entry should be keyed to the current store clock"
    );

    spec.state = WorkloadPhase::Running;
    spec.phase_version = 1;
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist updated spec");

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed spec");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Running),
        "load_spec must not return a stale cached state after a write"
    );
    assert_eq!(
        refreshed.phase_version, 1,
        "load_spec should return the latest persisted phase version"
    );
}

#[tokio::test]
async fn task_value_index_cache_reuses_snapshot_until_store_changes() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let first_spec = test_task_spec(&manager, "cache-index-a");
    manager
        .persist_spec(&first_spec)
        .await
        .expect("persist first task");

    let first = manager
        .load_workload_value_index()
        .await
        .expect("load first cached index");
    let second = manager
        .load_workload_value_index()
        .await
        .expect("load second cached index");
    assert!(
        Arc::ptr_eq(&first, &second),
        "unchanged workload stores should reuse the same decoded snapshot"
    );

    let second_spec = test_task_spec(&manager, "cache-index-b");
    manager
        .persist_spec(&second_spec)
        .await
        .expect("persist second task");

    let refreshed = manager
        .load_workload_value_index()
        .await
        .expect("load refreshed cached index");
    assert!(
        !Arc::ptr_eq(&first, &refreshed),
        "a store write should invalidate the cached decoded snapshot"
    );
    assert_eq!(
        refreshed.len(),
        2,
        "refreshed decoded snapshot should include the new task"
    );
}

/// Writes the local peer scheduling row used by task-manager drain-aware reconciliation tests.
async fn set_local_drain_requested(
    manager: &WorkloadManager,
    drain_requested: bool,
    task_stop_timeout_secs: Option<u32>,
) {
    let local_id = manager.local_node_id;
    let scheduling = PeerSchedulingState {
        schedulable: !drain_requested,
        drain_requested,
        updated_at_unix_ms: 1,
        actor_node_id: local_id,
        reason: drain_requested.then(|| "test drain".to_string()),
        drain_task_stop_timeout_secs: if drain_requested {
            task_stop_timeout_secs
        } else {
            None
        },
    };

    manager
        .core
        .registry
        .upsert_self_scheduling(scheduling)
        .await
        .expect("upsert local drain state");
}

/// Stores one managed local volume spec in the registry so task tests can exercise locality.
async fn create_managed_local_volume(
    manager: &WorkloadManager,
    name: &str,
    binding_mode: VolumeBindingMode,
    bound_node_id: Option<Uuid>,
    bound_node_name: Option<&str>,
) -> VolumeSpecValue {
    let spec = VolumeSpecValue::new(VolumeSpecDraft {
        name: name.to_string(),
        driver: VolumeDriver::Local(LocalVolumeSpec::managed(FilesystemOwnership::Daemon)),
        access_mode: VolumeAccessMode::ReadWriteOnce,
        binding_mode,
        reclaim_policy: VolumeReclaimPolicy::Retain,
        initial_capacity_bytes: None,
        labels: Vec::new(),
        bound_node_id,
        bound_node_name: bound_node_name.map(str::to_string),
    });
    manager
        .volumes
        .volume_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert managed local volume");
    spec
}

/// Stores one ready replicated volume and its public plan rows for workload tests.
async fn create_ready_replicated_volume(manager: &WorkloadManager, name: &str) -> VolumeSpecValue {
    let mut spec = VolumeSpecValue::new(VolumeSpecDraft {
        name: name.to_string(),
        driver: VolumeDriver::Replicated(ReplicatedVolumeSpec {
            ownership: FilesystemOwnership::Daemon,
            filesystem: crate::volumes::types::ReplicatedVolumeFilesystem::Ext4,
        }),
        access_mode: VolumeAccessMode::ReadWriteOnce,
        binding_mode: VolumeBindingMode::WaitForFirstConsumer,
        reclaim_policy: VolumeReclaimPolicy::Retain,
        initial_capacity_bytes: Some(64 * 1_024 * 1_024),
        labels: Vec::new(),
        bound_node_id: Some(manager.local_node_id),
        bound_node_name: Some(manager.local_node_name.clone()),
    });
    spec.binding_operation_id = Some(Uuid::new_v4());
    spec.binding_revision = 1;
    spec.plan_coordinator_node_id = Some(manager.local_node_id);
    manager
        .volumes
        .volume_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert replicated volume");

    let descriptor = SavedVolumeDescriptor::for_volume(
        spec.id,
        spec.volume_epoch,
        spec.initial_capacity_bytes.expect("replicated capacity"),
    )
    .expect("build replicated descriptor");
    let replicas = [manager.local_node_id, Uuid::new_v4(), Uuid::new_v4()];
    let plan = ReplicatedVolumePlan::new(
        spec.id,
        spec.volume_epoch,
        Uuid::new_v4(),
        manager.local_node_id,
        replicas,
        descriptor,
    );
    manager
        .volumes
        .volume_registry
        .upsert_plan(plan.clone())
        .await
        .expect("upsert replicated plan");

    let group_id =
        compute_replicated_volume_group_id(plan.descriptor.volume_id, plan.descriptor.generation);

    let state = VolumeNodeStateValue::new(
        spec.id,
        manager.local_node_id,
        manager.local_node_name.clone(),
        None,
        VolumeNodeState::Ready,
        spec.initial_capacity_bytes,
        spec.volume_epoch,
    )
    .with_group_id(group_id);
    manager
        .volumes
        .volume_registry
        .upsert_node_state(state)
        .await
        .expect("upsert replicated node state");

    let mut group = ReplicatedVolumeGroupStatusValue::new(
        spec.id,
        spec.volume_epoch,
        group_id,
        manager.local_node_id,
        VolumeStatus::Ready,
        12,
    );
    group.replicated_capacity_bytes = spec
        .initial_capacity_bytes
        .expect("replicated volume has initial capacity");
    group.copy_node_ids = replicas.to_vec();
    group.voter_node_ids = replicas.to_vec();
    manager
        .volumes
        .volume_registry
        .upsert_group_status(group)
        .await
        .expect("upsert replicated group status");

    spec
}

/// Builds one minimal task spec used by cache and store-view tests.
fn test_task_spec(manager: &WorkloadManager, name: &str) -> WorkloadSpec {
    WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: name.to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    }
}

/// An unreadable workload must stop launch before the runtime can use an older supplied spec.
#[tokio::test]
async fn runtime_launch_propagates_workload_read_failure() {
    use crate::store::replicated::workloads::WorkloadTables;
    use mantissa_store::table_set::TableSet;

    let (database, _directory) = temp_db("unreadable-workload");
    let (manager, _scheduler, runtime, _network_registry) =
        setup_manager_with_workload_database(None, None, Some(database.clone())).await;
    let spec = test_task_spec(&manager, "unreadable-workload");
    let transaction = database
        .begin_write()
        .expect("begin unreadable row fixture");
    {
        let mut values = transaction
            .open_table(WorkloadTables::values())
            .expect("open workload values");
        values
            .insert(
                UuidKey::from(spec.id).as_ref(),
                b"invalid register".as_slice(),
            )
            .expect("insert unreadable row");
    }
    transaction.commit().expect("commit unreadable row fixture");

    let error = manager
        .ensure_task_running(spec)
        .await
        .expect_err("unreadable state must stop runtime launch");

    assert!(
        error.to_string().starts_with("task lookup failed:"),
        "unexpected error: {error:#}"
    );
    assert!(
        runtime
            .list_instances(RuntimeListScope::All)
            .await
            .expect("list runtime instances")
            .is_empty()
    );
}

/// Exact owned-status lookup distinguishes delivery lag, ownership, and durable removal.
#[tokio::test]
async fn owned_workload_status_reports_exact_local_state() {
    let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;

    assert!(matches!(
        manager
            .owned_workload_status(Uuid::new_v4())
            .await
            .expect("look up missing workload"),
        OwnedWorkloadStatus::Missing
    ));

    let mut local = test_task_spec(&manager, "owned-status-local");
    local.state = WorkloadPhase::Running;
    manager
        .persist_specs_batch(&[local.clone()])
        .await
        .expect("persist local workload");
    match manager
        .owned_workload_status(local.id)
        .await
        .expect("look up local workload")
    {
        OwnedWorkloadStatus::Status(status) => {
            assert_eq!(status.id, local.id);
            assert_eq!(status.node_id, manager.local_node_id);
            assert_eq!(status.state, WorkloadPhase::Running);
        }
        other => panic!("expected owned status, got {other:?}"),
    }

    let mut foreign = test_task_spec(&manager, "owned-status-foreign");
    foreign.node_id = Uuid::new_v4();
    manager
        .persist_specs_batch(&[foreign.clone()])
        .await
        .expect("persist foreign workload");
    assert!(matches!(
        manager
            .owned_workload_status(foreign.id)
            .await
            .expect("look up foreign workload"),
        OwnedWorkloadStatus::NotOwned(node_id) if node_id == foreign.node_id
    ));

    manager
        .remove_spec_through_epoch(foreign.id, foreign.task_epoch)
        .await
        .expect("remove foreign workload");
    assert!(matches!(
        manager
            .owned_workload_status(foreign.id)
            .await
            .expect("look up removed workload"),
        OwnedWorkloadStatus::Removed
    ));
}

/// The workload capability exposes the target node's exact owned status without listing rows.
#[tokio::test(flavor = "current_thread")]
async fn owned_workload_status_rpc_returns_local_state() {
    let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;
    let mut spec = test_task_spec(&manager, "owned-status-rpc");
    spec.state = WorkloadPhase::Creating;
    manager
        .persist_specs_batch(&[spec.clone()])
        .await
        .expect("persist RPC workload");

    let client: mantissa_protocol::workload::workload::Client =
        new_client(WorkloadService::new(manager));
    let mut request = client.get_status_request();
    request.get().init_request().set_id(spec.id.as_bytes());
    let response = request
        .send()
        .promise
        .await
        .expect("request owned workload status");
    let result = response
        .get()
        .expect("read owned workload response")
        .get_result()
        .expect("read owned workload result");

    match read_owned_workload_status(result).expect("decode owned workload result") {
        OwnedWorkloadStatus::Status(status) => {
            assert_eq!(status.id, spec.id);
            assert_eq!(status.node_id, spec.node_id);
            assert_eq!(status.state, WorkloadPhase::Creating);
        }
        other => panic!("expected owned status, got {other:?}"),
    }
}

#[tokio::test]
async fn apply_target_assignment_batch_persists_target_rows_without_gossip() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;
            let coordinator_node_id = Uuid::new_v4();
            let mut spec = test_task_spec(&manager, "direct-assignment");
            spec.slot_ids = vec![1];
            spec.slot_id = Some(1);
            spec.lease_id = Some(Uuid::new_v4());
            spec.lease_coordinator_node_id = Some(coordinator_node_id);
            spec.admission_group_id = Some(Uuid::new_v4());
            spec.admission_state = WorkloadAdmissionState::PendingGroup;

            // Deliver a pending group assignment directly to the node that will run it.
            let applied = manager
                .apply_target_assignment_batch(
                    manager.core.registry.cluster_view().active_view(),
                    coordinator_node_id,
                    manager.local_node_id,
                    vec![spec.clone()],
                )
                .await
                .expect("apply assignment batch");

            // The assignment must survive with its lease and pending state intact without gossip.
            assert_eq!(applied, 1);
            let persisted = manager.load_spec(spec.id).await.expect("load applied spec");
            assert_eq!(persisted.id, spec.id);
            assert_eq!(persisted.node_id, manager.local_node_id);
            assert_eq!(persisted.lease_id, spec.lease_id);
            assert_eq!(
                persisted.admission_state,
                WorkloadAdmissionState::PendingGroup
            );
            assert!(
                manager.core.rx.try_recv().is_err(),
                "direct assignment apply should not enqueue workload gossip"
            );
        })
        .await;
}

#[tokio::test]
async fn apply_target_assignment_batch_rejects_foreign_target_rows() {
    let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;
    let coordinator_node_id = Uuid::new_v4();
    let mut spec = test_task_spec(&manager, "foreign-assignment");
    spec.node_id = Uuid::new_v4();

    let err = manager
        .apply_target_assignment_batch(
            manager.core.registry.cluster_view().active_view(),
            coordinator_node_id,
            manager.local_node_id,
            vec![spec],
        )
        .await
        .expect_err("foreign assignment should be rejected");

    assert!(
        err.to_string().contains("but local node is"),
        "unexpected error: {err:#}"
    );
}

/// An update queued in the parent cannot restore a workload purged during the split.
#[tokio::test]
async fn split_discards_queued_parent_workload_gossip() {
    use crate::cluster::ClusterId;
    use crate::store::replicated::cluster_views::ClusterViewStore;

    let (database, _directory) = temp_db("gossip-split");
    let (manager, _scheduler, _runtime, _network_registry) =
        setup_manager_with_workload_database(None, None, Some(database.clone())).await;
    let views = ClusterViewStore::new(database, manager.local_node_id).expect("open saved view");
    let view_state = manager.core.registry.cluster_view();
    let parent = view_state.active_view();
    let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
    let operation = Uuid::new_v4();
    let mut spec = test_task_spec(&manager, "parent-workload");
    spec.node_id = Uuid::new_v4();
    manager
        .persist_spec(&spec)
        .await
        .expect("save parent workload");
    let queued = WorkloadEvent::UpsertSpec(Box::new(spec.clone()));
    let queued_status = WorkloadEvent::UpsertStatus(Box::new(spec_to_status(&spec)));

    // Pause writes and prune the other child's task while the parent is still active in memory.
    views
        .pause_split_view_writes(parent, operation)
        .expect("pause before pruning");
    manager
        .core
        .store
        .purge_local(&UuidKey::from(spec.id))
        .await
        .expect("prune workload");

    // A queued status reaches the database check during pruning and must fail there.
    manager
        .apply_workload_gossip(queued_status, Some(parent))
        .await
        .expect_err("reject parent status during pruning");
    views
        .install_cluster_transition(operation, child, &[parent], &HashSet::from([spec.node_id]))
        .expect("install child");
    view_state.install(child, HashSet::from([spec.node_id]));

    // After the child is installed, a queued definition is ignored and the pruned row stays absent.
    manager
        .apply_workload_gossip(queued, Some(parent))
        .await
        .expect("discard old queued definition");
    assert!(
        manager
            .try_load_spec(spec.id)
            .await
            .expect("read pruned workload")
            .is_none()
    );
}

/// Committing a prepared group in a later view must not recreate its remote workload rows.
#[tokio::test]
async fn split_rejects_late_group_commit_after_pruning() {
    use crate::cluster::ClusterId;
    use crate::store::replicated::cluster_views::ClusterViewStore;

    let (database, _directory) = temp_db("gang-split");
    let (manager, _scheduler, _runtime, _network_registry) =
        setup_manager_with_workload_database(None, None, Some(database.clone())).await;
    let views = ClusterViewStore::new(database, manager.local_node_id).expect("open saved view");
    let parent = manager.core.registry.cluster_view().active_view();
    let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
    let mut pending = test_task_spec(&manager, "prepared-group");
    pending.node_id = Uuid::new_v4();
    pending.admission_group_id = Some(Uuid::new_v4());
    pending.admission_state = WorkloadAdmissionState::PendingGroup;
    manager
        .persist_spec(&pending)
        .await
        .expect("save prepared workload");

    // The split moves the pending workload's target to the other child and prunes its local row.
    let operation = Uuid::new_v4();
    views
        .pause_split_view_writes(parent, operation)
        .expect("pause before pruning");
    manager
        .core
        .store
        .purge_local(&UuidKey::from(pending.id))
        .await
        .expect("prune workload");
    views
        .install_cluster_transition(
            operation,
            child,
            &[parent],
            &HashSet::from([pending.node_id]),
        )
        .expect("install child");
    manager
        .core
        .registry
        .cluster_view()
        .install(child, HashSet::from([pending.node_id]));

    // The coordinator still has the prepared spec in memory. Its late commit must not recreate the row.
    let mut group = [(0, pending.clone())];
    let error = manager
        .mark_group_specs_committed(parent, &mut group)
        .await
        .expect_err("reject parent group commit");
    assert!(format!("{error:#}").contains("local cluster view changed"));
    assert!(
        manager
            .try_load_spec(pending.id)
            .await
            .expect("read pruned workload")
            .is_none()
    );
}

/// A target in the parent view must wait to accept a replacement from the child view.
#[tokio::test]
async fn apply_target_assignment_batch_waits_for_the_child_view() {
    use crate::cluster::{ClusterId, ClusterViewId};
    use crate::store::replicated::cluster_views::ClusterViewStore;
    use crate::workload::service::write_spec;

    tokio::task::LocalSet::new()
        .run_until(async {
            let (database, _directory) = temp_db("assignment-view");
            let views = ClusterViewStore::new(database.clone(), Uuid::new_v4())
                .expect("open saved cluster view");
            let (manager, _scheduler, _runtime, _network_registry) =
                setup_manager_with_workload_database(None, None, Some(database)).await;
            let view_state = manager.core.registry.cluster_view();
            let child = ClusterViewId::new(
                ClusterId::from_uuid(Uuid::new_v4()),
                view_state.active_view().epoch + 1,
            );
            let coordinator = Uuid::new_v4();
            let mut spec = test_task_spec(&manager, "child-replacement");
            spec.admission_group_id = Some(Uuid::new_v4());
            spec.admission_state = WorkloadAdmissionState::PendingGroup;
            let client: mantissa_protocol::workload::workload::Client =
                new_client(WorkloadService::new(manager.clone()));

            // Send the same child assignment over RPC at each point in the view change.
            let send_assignment = || {
                let mut rpc = client.apply_assignments_request();
                let mut request = rpc.get().init_request();
                request.set_coordinator_node_id(coordinator.as_bytes());
                request.set_target_node_id(manager.local_node_id.as_bytes());
                child.write_capnp(request.reborrow().init_view());
                write_spec(request.init_specs(1).get(0), &spec);
                rpc.send().promise
            };

            // The target still reports the parent view and must reject the child assignment.
            let error = send_assignment()
                .await
                .err()
                .expect("reject an assignment from the child while still in the parent view");

            assert!(
                error.to_string().contains("does not match the target view"),
                "{error}"
            );
            assert!(
                manager.load_spec(spec.id).await.is_err(),
                "the parent must have no replacement row"
            );

            // Even if the in-memory view matches, the saved view must agree before writing any rows.
            view_state.install(child, Default::default());
            let error = send_assignment()
                .await
                .err()
                .expect("reject the assignment until the child view is durable");
            assert!(
                error.to_string().contains("local cluster view changed"),
                "{error}"
            );
            assert!(manager.load_spec(spec.id).await.is_err());

            // Once both views match, the same RPC must save the assignment.
            views.write_active_view(child).expect("save the child view");
            let response = send_assignment()
                .await
                .expect("apply the same assignment after installing the child view");
            let applied = response
                .get()
                .expect("read assignment response")
                .get_response()
                .expect("read applied rows")
                .get_applied();

            assert_eq!(applied, 1);
            assert_eq!(
                manager
                    .load_spec(spec.id)
                    .await
                    .expect("load the child replacement")
                    .id,
                spec.id
            );
        })
        .await;
}

#[tokio::test]
async fn coordinate_service_shard_assignments_starts_and_reuses_rows() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let service_name = "svc";
    let service_epoch = 3;
    let task_id = Uuid::new_v4();
    let launch_request = WorkloadStartRequest {
        name: "svc-api-1".to_string(),
        execution: empty_resolved_execution("img"),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(task_id),
        slot_ids: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(
            WorkloadServiceMetadata::new(service_name, "api", 1).with_service_epoch(service_epoch),
        )),
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: Some(manager.local_node_id),
    };
    let shard_request = ServiceShardAssignmentRequest {
        owner_node_id: Uuid::new_v4(),
        coordinator_node_id: manager.local_node_id,
        service_id: crate::services::types::compute_service_id(service_name),
        service_epoch,
        shard_index: 0,
        requests: vec![launch_request],
    };

    let first = manager
        .coordinate_service_shard_assignments(shard_request.clone())
        .await
        .expect("coordinate shard first time");
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].id, task_id);
    assert_eq!(first[0].node_id, manager.local_node_id);
    assert_eq!(first[0].state, WorkloadPhase::Running);
    assert_eq!(
        mock_cm.created.lock().await.len(),
        1,
        "first shard coordination should create one runtime instance"
    );

    let second = manager
        .coordinate_service_shard_assignments(shard_request)
        .await
        .expect("coordinate shard retry");
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].id, task_id);
    assert_eq!(
        mock_cm.created.lock().await.len(),
        1,
        "retry should return the existing row instead of starting another instance"
    );
}

#[tokio::test]
async fn coordinate_service_shard_assignments_reuses_existing_row_on_different_target() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;
    let service_name = "svc";
    let service_epoch = 3;
    let task_id = Uuid::new_v4();
    let proposed_target = manager.local_node_id;
    let existing_target = Uuid::new_v4();
    let execution = empty_resolved_execution("img");
    let owner = WorkloadOwner::ServiceReplica(
        WorkloadServiceMetadata::new(service_name, "api", 1).with_service_epoch(service_epoch),
    );

    let mut existing = test_task_spec(&manager, "svc-api-1");
    existing.id = task_id;
    existing.node_id = existing_target;
    existing.owner = Some(owner.clone());
    existing.state = WorkloadPhase::Running;
    existing.cpu_millis = execution.cpu_millis;
    existing.memory_bytes = execution.memory_bytes;
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(existing.clone())))
        .await
        .expect("persist existing shard row");

    let launch_request = WorkloadStartRequest {
        name: existing.name.clone(),
        execution,
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(task_id),
        slot_ids: Vec::new(),
        owner: Some(owner),
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: Some(proposed_target),
    };
    let shard_request = ServiceShardAssignmentRequest {
        owner_node_id: Uuid::new_v4(),
        coordinator_node_id: manager.local_node_id,
        service_id: crate::services::types::compute_service_id(service_name),
        service_epoch,
        shard_index: 0,
        requests: vec![launch_request],
    };

    let reused = manager
        .coordinate_service_shard_assignments(shard_request)
        .await
        .expect("coordinate shard with existing row on another target");

    assert_eq!(reused.len(), 1);
    assert_eq!(reused[0].id, existing.id);
    assert_eq!(reused[0].node_id, existing.node_id);
    assert_eq!(reused[0].owner, existing.owner);
    assert_eq!(reused[0].state, existing.state);
    assert!(
        mock_cm.created.lock().await.is_empty(),
        "existing deterministic row should be reused without starting another instance"
    );
}

#[tokio::test]
async fn coordinate_service_shard_assignments_rejects_wrong_coordinator() {
    let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;
    let service_name = "svc";
    let err = manager
        .coordinate_service_shard_assignments(ServiceShardAssignmentRequest {
            owner_node_id: Uuid::new_v4(),
            coordinator_node_id: Uuid::new_v4(),
            service_id: crate::services::types::compute_service_id(service_name),
            service_epoch: 1,
            shard_index: 2,
            requests: Vec::new(),
        })
        .await
        .expect_err("wrong coordinator should be rejected");

    assert!(
        err.to_string().contains("targets coordinator"),
        "unexpected error: {err:#}"
    );
}

#[tokio::test]
async fn materialize_remote_specs_persists_for_sync_repair_without_gossip() {
    let (manager, _scheduler, _runtime, _network_registry) = setup_manager().await;
    let peer_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let plan = super::planner::PreparedRemoteStartPlan {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        index: 0,
        id: task_id,
        lease_id: Uuid::new_v4(),
        lease_coordinator_node_id: manager.local_node_id,
        name: "remote-direct".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        slot_ids: vec![1],
        gpu_device_ids: Vec::new(),
        peer_id,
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
        owner: None,
    };

    // Save the remote assignment in the coordinator's view so sync can deliver it later.
    let view = manager.core.registry.cluster_view().active_view();
    let specs = match manager.materialize_remote_specs(view, &[plan]).await {
        Ok(specs) => specs,
        Err(ExecutionError::Retry(err)) | Err(ExecutionError::Fatal(err)) => {
            panic!("materialize remote spec: {err:#}")
        }
    };

    assert_eq!(specs.len(), 1);
    let materialized = &specs[0].1;
    assert_eq!(materialized.id, task_id);
    assert_eq!(materialized.node_id, peer_id);
    assert_eq!(
        materialized.lease_coordinator_node_id,
        Some(manager.local_node_id)
    );

    // The coordinator keeps a durable row and does not broadcast the pending assignment as gossip.
    let persisted = manager
        .load_spec(task_id)
        .await
        .expect("load owner-side remote assignment");
    assert_eq!(persisted.node_id, peer_id);
    assert!(
        manager.core.rx.try_recv().is_err(),
        "remote assignment materialization should not enqueue Pending gossip"
    );
}

/// Builds one default resolved execution spec so workload-start tests only
/// override relevant fields.
fn empty_resolved_execution(image: &str) -> ResolvedExecutionSpec {
    ResolvedExecutionSpec {
        resolved_execution: None,
        sandbox_policy: None,
        image: image.to_string(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 200,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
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

/// Builds one service task template with a single required overlay network.
fn networked_service_template(name: &str, network_id: Uuid) -> TaskTemplateSpecValue {
    TaskTemplateSpecValue {
        name: name.to_string(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: ExecutionSpec {
            resolved_execution: None,
            sandbox_policy: None,
            image: "img".to_string(),
            command: Vec::new(),
            tty: false,
            cpu_millis: 200,
            memory_bytes: 64 * 1_024 * 1_024,
            gpu: Default::default(),
            restart_policy: None,
            termination_grace_period_secs: None,
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: None,
            secret_files: Vec::new(),
            volumes: Vec::new(),
            networks: vec![TaskTemplateNetworkRequirement::new("default", network_id)],
            ports: Vec::new(),
            placement: Default::default(),
        },
        depends_on: Vec::new(),
        replicas: 1,
        readiness: None,
        public_port: None,
        public_protocol: Some(ServicePortProtocol::Tcp),
        public_source_cidrs: Vec::new(),
        public_ingress: PublicIngressPolicy::AllNodes,
        placement_preferences: Vec::new(),
        autoscale: None,
    }
}

/// Build a guest request that can be normalized and placed without pulling an image.
fn guest_request(name: &str) -> WorkloadStartRequest {
    WorkloadStartRequest {
        name: name.into(),
        execution: empty_resolved_execution("img"),
        execution_platform: ExecutionPlatform::MicroVm,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    }
}

/// The first RTX choice must change to leave both high-compute cards free.
/// Check the final plans even when the last task consumes the last CPU slot.
#[tokio::test]
async fn local_gpu_plans_use_final_bindings_after_rematching() -> Result<()> {
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use crate::scheduler::GpuDeviceSpec;
    use crate::scheduler::placement::PlacementStrategy;

    let (mut manager, scheduler, _, _) = setup_manager().await;
    let mut runtime = InMemoryRuntimeBackend::default();
    let mut devices = Vec::new();
    for (address, model, memory, compute) in [
        ("0000:01:00.0", "RTX 4090", 24, "8.9"),
        ("0000:02:00.0", "RTX A6000", 48, "8.6"),
        ("0000:03:00.0", "H100", 80, "9.0"),
    ] {
        runtime.vfio_gpu_addresses.push(address.into());
        let mut device = GpuDeviceSpec::new(
            format!("vfio:{address}"),
            devices.len() as u32,
            None,
            None,
            model,
            memory << 30,
        );
        device.capabilities.compute_capability = compute.parse().unwrap();
        devices.push(device);
    }

    manager.runtime.runtime_set = RuntimeSet::singleton("firecracker", Arc::new(runtime));
    let slots = (1..=3).map(|id| SlotSpec::new(id, SlotCapacity::new(2000, 4 << 30)));
    scheduler.init_resources(slots, devices).await?;

    let mut rtx = guest_request("graphics");
    rtx.execution.gpu.count = 1;
    rtx.execution.gpu.model = "RTX".into();
    let mut compute = guest_request("first");
    compute.execution.gpu.count = 1;
    compute.execution.gpu.min_compute_capability = "8.9".parse().unwrap();
    let mut second = compute.clone();
    second.name = "second".into();
    let mut intents = WorkloadManager::build_start_intents(vec![rtx, compute, second])?;

    for strategy in [PlacementStrategy::Spread, PlacementStrategy::Binpack] {
        for intent in &mut intents {
            intent.placement.strategy = strategy;
        }

        let plans = manager.compute_assignment(&intents).await?.local;
        assert_eq!(plans.len(), 3);
        assert_eq!(plans[0].gpu_device_ids, ["vfio:0000:02:00.0"]);
        assert_eq!(plans[1].gpu_device_ids, ["vfio:0000:03:00.0"]);
        assert_eq!(plans[2].gpu_device_ids, ["vfio:0000:01:00.0"]);
    }

    Ok(())
}

/// MicroVM placement must require a GPU-capable contract and still reject direct host ports.
#[test]
fn build_start_intents_requires_microvm_gpu_support_and_rejects_host_ports() {
    let request = guest_request("guest");
    let accepted = WorkloadManager::build_start_intents(vec![request.clone()])
        .expect("normalize guest request");

    assert_eq!(
        accepted[0].isolation_profile.as_deref(),
        Some("firecracker")
    );

    let mut gpu_request = request.clone();
    gpu_request.execution.gpu.count = 1;

    let intents =
        WorkloadManager::build_start_intents(vec![gpu_request]).expect("normalize a GPU request");

    assert_eq!(intents[0].gpu.count, 1);
    assert!(
        intents[0]
            .required_runtime_features
            .iter()
            .any(|feature| feature == "gpu")
    );

    let mut port_request = request;
    port_request.execution.ports = vec![crate::workload::types::WorkloadPortBinding {
        name: "http".into(),
        target_port: 80,
        host_port: 8080,
        host_ip: "127.0.0.1".into(),
        protocol: crate::workload::types::WorkloadPortProtocol::Tcp,
    }];

    assert!(
        WorkloadManager::build_start_intents(vec![port_request]).is_err(),
        "microVM admission accepted a host port binding"
    );
}

/// Resolving network references must not discard artifact choices or a typed sandbox policy.
#[test]
fn network_mapping_preserves_immutable_execution_metadata() {
    let mut execution = empty_resolved_execution("img");
    let (resolved, policy, _) = crate::workload::execution::test_execution_metadata();
    execution.resolved_execution = Some(resolved.clone());
    execution.sandbox_policy = Some(policy.clone());
    execution.networks = vec![Uuid::new_v4()];

    let mapped = execution.map_networks(ToString::to_string);

    assert_eq!(mapped.resolved_execution, Some(resolved));
    assert_eq!(mapped.sandbox_policy, Some(policy));
    assert_eq!(mapped.networks, vec![execution.networks[0].to_string()]);
}

#[test]
fn build_start_intents_rejects_missing_resource_request() {
    let mut execution = empty_resolved_execution("img");
    execution.cpu_millis = 0;
    execution.memory_bytes = 0;
    let request = WorkloadStartRequest {
        name: "unbounded".to_string(),
        execution,
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let err = match WorkloadManager::build_start_intents(vec![request]) {
        Ok(_) => panic!("missing resource request must fail admission"),
        Err(error) => error,
    };

    assert!(
        err.to_string().contains("cpu_millis and memory_bytes"),
        "unexpected error: {err:#}"
    );
}

/// Builds one standalone task request that mounts a single resolved volume reference.
fn standalone_volume_task_request(volume: &VolumeSpecValue, target: &str) -> WorkloadStartRequest {
    WorkloadStartRequest {
        name: "volume-task".into(),
        execution: ResolvedExecutionSpec {
            volumes: vec![crate::task::types::TaskVolumeMount {
                volume_id: volume.id,
                volume_name: volume.name.clone(),
                target: target.to_string(),
                read_only: false,
            }],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    }
}

#[tokio::test]
async fn start_workload_reserves_slot_and_records_resources() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let slot_id = slot_spec.slot_id;
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload(
            "svc",
            "img",
            vec!["/bin/echo".into()],
            200,
            64 * 1_024 * 1_024,
            None,
        )
        .await
        .expect("start container");

    assert_eq!(spec.cpu_millis, 200);
    assert_eq!(spec.memory_bytes, 64 * 1_024 * 1_024);
    assert_eq!(spec.slot_ids, vec![slot_id]);

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 1);
    let limits = mock_cm.limits.lock().await.clone();
    assert_eq!(limits.len(), 1);
    let recorded = limits[0];
    assert_eq!(recorded.memory_bytes, Some(64 * 1_024 * 1_024));
    assert_eq!(recorded.cpu_millis, Some(200));
    assert_eq!(mock_cm.open_stdin.lock().await.as_slice(), &[true]);
}

#[tokio::test]
async fn running_service_task_on_draining_node_marks_failed_instead_of_restart_pending() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;
    set_local_drain_requested(&manager, true, None).await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "svc-api-1".to_string(),
        image: "ghcr.io/demo/api:latest".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        restart_policy: Some(WorkloadRestartPolicy {
            name: WorkloadRestartPolicyKind::Always,
            max_retry_count: None,
        }),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "api", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager
        .persist_spec(&spec)
        .await
        .expect("persist service task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile draining running task");

    let latest = manager
        .inspect_workload(spec.id)
        .await
        .expect("inspect updated task");
    assert_eq!(
        latest.state,
        WorkloadPhase::Failed,
        "draining service task should fail instead of looping back to pending"
    );
    assert!(
        mock_cm.created.lock().await.is_empty(),
        "draining running task should not create a replacement container locally"
    );
}

#[tokio::test]
async fn pending_service_task_on_draining_node_does_not_launch_locally() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;
    set_local_drain_requested(&manager, true, None).await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "svc-api-1".to_string(),
        image: "ghcr.io/demo/api:latest".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        restart_policy: Some(WorkloadRestartPolicy {
            name: WorkloadRestartPolicyKind::Always,
            max_retry_count: None,
        }),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "api", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager
        .persist_spec(&spec)
        .await
        .expect("persist pending task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile draining pending task");

    let latest = manager
        .inspect_workload(spec.id)
        .await
        .expect("inspect updated task");
    assert_eq!(
        latest.state,
        WorkloadPhase::Failed,
        "draining service task should fail instead of launching locally"
    );
    assert!(
        mock_cm.created.lock().await.is_empty(),
        "draining pending task should not create a local instance"
    );
}

#[tokio::test]
async fn pull_image_for_task_retries_and_tracks_phase_progress() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "pull-retry".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![1],
        slot_id: Some(1),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    {
        let mut errors = mock_cm.pull_errors.lock().await;
        errors.push_back(RuntimeError::OperationFailed(
            "temporary pull failure #1".into(),
        ));
        errors.push_back(RuntimeError::OperationFailed(
            "temporary pull failure #2".into(),
        ));
    }

    manager
        .pull_image_for_task(&spec)
        .await
        .expect("pull should succeed after retries");

    let pull_calls = mock_cm.pull_calls.lock().await.clone();
    assert_eq!(pull_calls.len(), 3, "pull should retry twice then succeed");

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed task");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Pulling),
        "task should remain in pulling phase until create starts"
    );
    assert_eq!(refreshed.phase_progress.as_deref(), Some("3/3"));
    assert_eq!(refreshed.phase_reason.as_deref(), Some("pulling image"));
}

#[tokio::test]
async fn same_state_pulling_progress_stays_local_only() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "pull-local-only".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![1],
        slot_id: Some(1),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .update_task_phase(
            spec.id,
            WorkloadPhase::Pulling,
            Some("pulling image".to_string()),
            Some("1/3".to_string()),
        )
        .await
        .expect("record initial pulling phase");
    manager
        .update_task_phase(
            spec.id,
            WorkloadPhase::Pulling,
            Some("pull retry backoff".to_string()),
            Some("2/3".to_string()),
        )
        .await
        .expect("record pulling progress locally");

    let first_round_pending = manager
        .flush_dirty_gossip_events()
        .await
        .expect("flush buffered gossip");
    assert!(
        first_round_pending,
        "initial pulling transition should stay dirty for wider fanout coverage"
    );

    let outbound = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive initial pulling transition");
    match outbound {
        Message::Workload {
            event: WorkloadEvent::UpsertSpec(outbound_spec),
            ..
        } => {
            assert_eq!(outbound_spec.id, spec.id);
            assert_eq!(outbound_spec.state, WorkloadPhase::Pulling);
        }
        _ => panic!("unexpected outbound message for pulling transition"),
    }

    let next =
        tokio::time::timeout(std::time::Duration::from_millis(20), manager.core.rx.recv()).await;
    assert!(
        next.is_err(),
        "same-state pulling progress should not enqueue a second logical gossip event"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("reload task after local-only pulling progress");
    assert_eq!(refreshed.state, WorkloadPhase::Pulling);
    assert_eq!(
        refreshed.phase_reason.as_deref(),
        Some("pull retry backoff")
    );
    assert_eq!(refreshed.phase_progress.as_deref(), Some("2/3"));
}

#[tokio::test]
async fn dirty_gossip_flush_retries_latest_event_for_bounded_coverage_rounds() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let spec = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Running,
        2,
        4,
        now.to_rfc3339(),
    );
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
        .await
        .expect("buffer running task");

    for round in 0..WORKLOAD_GOSSIP_COVERAGE_ROUNDS {
        let has_pending = manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush dirty gossip round");
        assert_eq!(
            has_pending,
            round + 1 < WORKLOAD_GOSSIP_COVERAGE_ROUNDS,
            "dirty workload retention should expire after the configured coverage rounds"
        );

        let outbound = manager
            .core
            .rx
            .recv()
            .await
            .expect("receive running workload gossip");
        match outbound {
            Message::Workload {
                event: WorkloadEvent::UpsertSpec(outbound_spec),
                ..
            } => {
                assert_eq!(outbound_spec.id, task_id);
                assert_eq!(outbound_spec.state, WorkloadPhase::Running);
            }
            _ => panic!("unexpected outbound message for running task"),
        }
    }

    let next =
        tokio::time::timeout(std::time::Duration::from_millis(20), manager.core.rx.recv()).await;
    assert!(
        next.is_err(),
        "coverage rounds should stop once the bounded dirty budget is exhausted"
    );
}

#[tokio::test]
async fn dirty_gossip_remove_is_not_replaced_by_late_task_state() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();
    let stopping = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Stopping,
        2,
        4,
        now.to_rfc3339(),
    );

    manager
        .enqueue_gossip_best_effort(WorkloadEvent::Remove {
            id: task_id,
            task_epoch: 2,
        })
        .await
        .expect("buffer task removal");
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(stopping)))
        .await
        .expect("buffer late stopping state");

    manager
        .flush_dirty_gossip_events()
        .await
        .expect("flush buffered task removal");
    let outbound = manager.core.rx.recv().await.expect("receive task removal");
    assert!(matches!(
        outbound,
        Message::Workload {
            event: WorkloadEvent::Remove { id, .. },
            ..
        } if id == task_id
    ));

    let extra =
        tokio::time::timeout(std::time::Duration::from_millis(20), manager.core.rx.recv()).await;
    assert!(
        extra.is_err(),
        "late task state must not replace or accompany its buffered removal"
    );
}

#[tokio::test]
async fn pull_image_for_task_skips_pull_when_image_exists_locally() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "pull-skip".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![1],
        slot_id: Some(1),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    mock_cm
        .present_images
        .lock()
        .await
        .insert(spec.image.clone());

    manager
        .pull_image_for_task(&spec)
        .await
        .expect("pull should be skipped when image exists locally");

    let pull_calls = mock_cm.pull_calls.lock().await.clone();
    assert!(
        pull_calls.is_empty(),
        "existing local image should not trigger docker pull"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed task");
    assert_eq!(refreshed.state, WorkloadPhase::Pending);
    assert!(refreshed.phase_reason.is_none());
    assert!(refreshed.phase_progress.is_none());
}

/// A persisted pending workload needs an assigned slot before it can launch.
#[tokio::test]
async fn reconcile_rejects_missing_slot_assignments() {
    let (manager, _scheduler, runtime, _network_registry) = setup_manager().await;
    let spec = test_task_spec(&manager, "missing-slots");
    manager
        .persist_spec(&spec)
        .await
        .expect("persist pending workload without slots");

    let err = manager
        .reconcile_local_task(spec)
        .await
        .expect_err("reconcile should fail without slot assignments");

    assert!(
        err.to_string()
            .contains("missing scheduler slot assignments"),
        "unexpected error: {err:#}"
    );
    assert!(runtime.created.lock().await.is_empty());
}

#[tokio::test]
async fn reconcile_pending_task_reserves_assigned_slots_before_launch() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "slot-guard".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![slot_spec.slot_id],
        slot_id: Some(slot_spec.slot_id),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile pending task");

    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == slot_spec.slot_id)
        .expect("slot present");
    match &slot.state {
        SlotState::Reserved(reservation) => {
            assert_eq!(reservation.owner, manager.local_node_id);
            assert_eq!(reservation.task_id, Some(spec.id));
        }
        SlotState::Leased(_) => panic!("slot should be committed before task reconcile completes"),
        SlotState::Free => panic!("slot should be reserved for reconciled task"),
    }

    assert_eq!(mock_cm.created.lock().await.len(), 1);
}

#[tokio::test]
async fn pending_group_workload_rows_are_not_adopted() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let mut spec = test_task_spec(&manager, "pending-gang");
    spec.slot_ids = vec![slot_spec.slot_id];
    spec.slot_id = Some(slot_spec.slot_id);
    spec.admission_group_id = Some(Uuid::new_v4());
    spec.admission_state = WorkloadAdmissionState::PendingGroup;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec)
        .await
        .expect("pending group reconcile should no-op");

    assert!(
        mock_cm.created.lock().await.is_empty(),
        "pending group rows must not create runtime instances"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::active_only())
            .await
            .expect("list active workloads")
            .is_empty(),
        "pending group rows must not appear in the default active view"
    );
    assert_eq!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list all workloads")
            .len(),
        1,
        "pending group rows should remain visible in the full debug view"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        matches!(snapshot.slots[0].state, SlotState::Free),
        "pending group reconcile should not reserve scheduler slots"
    );
}

#[tokio::test]
async fn expired_pending_group_workload_rows_are_aborted_and_removed() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");

    let expired_at = Utc::now()
        - ChronoDuration::milliseconds(
            i64::try_from(DEFAULT_PREPARED_LEASE_TTL_MS).expect("test ttl should fit in i64") + 1,
        );
    let mut spec = test_task_spec(&manager, "expired-pending-gang");
    spec.id = task_id;
    spec.created_at = expired_at.to_rfc3339();
    spec.updated_at = expired_at.to_rfc3339();
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::PendingGroup;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec)
        .await
        .expect("expired pending group reconcile should clean up");

    assert!(
        mock_cm.created.lock().await.is_empty(),
        "expired pending group cleanup must not create runtime instances"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list workloads")
            .is_empty(),
        "expired pending group rows should be removed"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "expired pending group cleanup should release prepared scheduler leases"
    );
}

#[tokio::test]
async fn committed_group_workload_rows_become_adoptable() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");
    scheduler
        .commit_task_lease_group(group_id, manager.local_node_id, &prepared.leases)
        .await
        .expect("commit group lease");
    persist_test_admission_group(
        &manager,
        group_id,
        WorkloadAdmissionGroupPhase::CommitDecided,
        vec![task_id],
        vec![manager.local_node_id],
        super::unix_ms(Utc::now()).saturating_add(DEFAULT_PREPARED_LEASE_TTL_MS),
    )
    .await;

    let mut spec = test_task_spec(&manager, "committed-gang");
    spec.id = task_id;
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::GroupCommitted;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("committed group row should start");

    assert_eq!(mock_cm.created.lock().await.len(), 1);
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == spec.slot_ids[0])
        .expect("slot present");
    match &slot.state {
        SlotState::Reserved(reservation) => {
            assert_eq!(reservation.task_id, Some(task_id));
            assert_eq!(reservation.group_id, Some(group_id));
        }
        other => panic!("committed group slot should stay reserved, got {other:?}"),
    }
}

#[tokio::test]
async fn committed_group_reconcile_reacquires_free_slots_with_group_id() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let mut spec = test_task_spec(&manager, "committed-gang-repair");
    spec.slot_ids = vec![slot_spec.slot_id];
    spec.slot_id = Some(slot_spec.slot_id);
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::GroupCommitted;
    persist_test_admission_group(
        &manager,
        group_id,
        WorkloadAdmissionGroupPhase::CommitDecided,
        vec![spec.id],
        vec![manager.local_node_id],
        super::unix_ms(Utc::now()).saturating_add(DEFAULT_PREPARED_LEASE_TTL_MS),
    )
    .await;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("committed group row should repair its reservation and start");

    assert_eq!(mock_cm.created.lock().await.len(), 1);
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == slot_spec.slot_id)
        .expect("slot present");
    match &slot.state {
        SlotState::Reserved(reservation) => {
            assert_eq!(reservation.task_id, Some(spec.id));
            assert_eq!(reservation.group_id, Some(group_id));
        }
        other => panic!("repaired group slot should be reserved, got {other:?}"),
    }
}

#[tokio::test]
async fn group_committed_without_admission_record_is_not_adopted() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let mut spec = test_task_spec(&manager, "missing-decision-gang");
    spec.slot_ids = vec![slot_spec.slot_id];
    spec.slot_id = Some(slot_spec.slot_id);
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::GroupCommitted;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec)
        .await
        .expect("missing decision should no-op");

    assert!(
        mock_cm.created.lock().await.is_empty(),
        "grouped rows without a durable commit decision must not start"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "grouped rows without a durable commit decision must not reserve slots"
    );
}

#[tokio::test]
async fn pending_group_with_commit_decision_is_promoted_and_started() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");
    scheduler
        .commit_task_lease_group(group_id, manager.local_node_id, &prepared.leases)
        .await
        .expect("commit group lease");
    persist_test_admission_group(
        &manager,
        group_id,
        WorkloadAdmissionGroupPhase::CommitDecided,
        vec![task_id],
        vec![manager.local_node_id],
        super::unix_ms(Utc::now()).saturating_add(DEFAULT_PREPARED_LEASE_TTL_MS),
    )
    .await;

    let mut spec = test_task_spec(&manager, "pending-commit-decision");
    spec.id = task_id;
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.lease_id = Some(prepared.leases[0].lease_id);
    spec.lease_coordinator_node_id = Some(manager.local_node_id);
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::PendingGroup;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("commit decision should promote and start pending group row");

    assert_eq!(mock_cm.created.lock().await.len(), 1);
    let persisted = manager
        .load_spec(task_id)
        .await
        .expect("load promoted task");
    assert_eq!(
        persisted.admission_state,
        WorkloadAdmissionState::GroupCommitted
    );
    assert_eq!(persisted.admission_group_id, Some(group_id));
    assert!(persisted.lease_id.is_none());
    assert!(persisted.lease_coordinator_node_id.is_none());
}

#[tokio::test]
async fn expired_preparing_admission_group_aborts_member_and_releases_lease() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");
    persist_test_admission_group(
        &manager,
        group_id,
        WorkloadAdmissionGroupPhase::Preparing,
        vec![task_id],
        vec![manager.local_node_id],
        super::unix_ms(Utc::now()).saturating_sub(1),
    )
    .await;

    let mut spec = test_task_spec(&manager, "expired-preparing-decision");
    spec.id = task_id;
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.lease_id = Some(prepared.leases[0].lease_id);
    spec.lease_coordinator_node_id = Some(manager.local_node_id);
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::PendingGroup;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_admission_groups()
        .await
        .expect("expired preparing group should abort");

    assert!(
        mock_cm.created.lock().await.is_empty(),
        "expired preparing admission must not create runtime instances"
    );
    assert!(
        manager.load_spec(task_id).await.is_err(),
        "expired preparing admission should remove the member row"
    );
    let record = manager
        .load_admission_group_record(group_id)
        .await
        .expect("load admission group")
        .expect("admission group retained");
    assert_eq!(record.phase, WorkloadAdmissionGroupPhase::AbortDecided);
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "expired preparing admission should release scheduler leases"
    );
}

#[tokio::test]
async fn abort_decision_removes_committed_member_and_releases_reservation() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");
    scheduler
        .commit_task_lease_group(group_id, manager.local_node_id, &prepared.leases)
        .await
        .expect("commit group lease");
    persist_test_admission_group(
        &manager,
        group_id,
        WorkloadAdmissionGroupPhase::AbortDecided,
        vec![task_id],
        vec![manager.local_node_id],
        super::unix_ms(Utc::now()).saturating_add(DEFAULT_PREPARED_LEASE_TTL_MS),
    )
    .await;

    let mut spec = test_task_spec(&manager, "abort-committed-decision");
    spec.id = task_id;
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::GroupCommitted;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .reconcile_local_task(spec)
        .await
        .expect("abort decision should clean committed member");

    assert!(
        mock_cm.created.lock().await.is_empty(),
        "abort decision must not create runtime instances"
    );
    assert!(
        manager.load_spec(task_id).await.is_err(),
        "abort decision should remove the committed member row"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "abort decision should release committed reservations"
    );
}

#[tokio::test]
async fn reconcile_uses_latest_persisted_slot_assignment() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let mut stale_argument = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "stale-assignment".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![slot_spec.slot_id],
        slot_id: Some(slot_spec.slot_id),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };

    // Persist a fresher snapshot with missing assignments to emulate a concurrent CRDT update
    // landing after this reconcile request was queued.
    stale_argument.updated_at = Utc::now().to_rfc3339();
    let mut persisted = stale_argument.clone();
    persisted.slot_ids.clear();
    persisted.slot_id = None;
    manager
        .persist_spec(&persisted)
        .await
        .expect("persist latest view");

    let err = manager
        .reconcile_local_task(stale_argument)
        .await
        .expect_err("reconcile should reject missing persisted assignments");
    assert!(
        err.to_string()
            .contains("missing scheduler slot assignments"),
        "unexpected error: {err}"
    );

    assert_eq!(mock_cm.created.lock().await.len(), 0);

    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == slot_spec.slot_id)
        .expect("slot present");
    assert!(
        matches!(slot.state, SlotState::Free),
        "slot should remain free when reconcile aborts on stale assignments"
    );
}

#[tokio::test]
async fn update_task_phase_ignores_stale_regression_from_running() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("phase-guard", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));

    let updated = manager
        .update_task_phase(
            spec.id,
            WorkloadPhase::Pulling,
            Some("pulling image".to_string()),
            Some("1/3".to_string()),
        )
        .await
        .expect("update phase should not fail");
    assert!(
        matches!(updated.state, WorkloadPhase::Running),
        "running state should not regress to pulling"
    );
    assert_eq!(
        updated.phase_reason, spec.phase_reason,
        "stale pulling phase should be ignored"
    );
    assert_eq!(
        updated.phase_progress, spec.phase_progress,
        "stale pulling progress should be ignored"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed task");
    assert!(matches!(refreshed.state, WorkloadPhase::Running));
    assert_eq!(mock_cm.created.lock().await.len(), 1);
}

#[tokio::test]
async fn update_task_phase_ignores_stale_regression_from_creating_to_pulling() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: Uuid::new_v4(),
        name: "phase-order".into(),
        image: "img".into(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Creating,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".into(),
        slot_ids: vec![1],
        slot_id: Some(1),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 1,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    let updated = manager
        .update_task_phase(
            spec.id,
            WorkloadPhase::Pulling,
            Some("pull retry backoff".to_string()),
            Some("2/3".to_string()),
        )
        .await
        .expect("stale pulling update should not fail");

    assert_eq!(updated.state, WorkloadPhase::Creating);
    assert_eq!(updated.phase_reason, spec.phase_reason);
    assert_eq!(updated.phase_progress, spec.phase_progress);

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("reload task after stale pulling update");
    assert_eq!(refreshed.state, WorkloadPhase::Creating);
    assert!(refreshed.phase_reason.is_none());
    assert!(refreshed.phase_progress.is_none());
}

#[test]
fn compare_task_causality_prefers_epoch_then_phase_version() {
    let now = Utc::now();
    let id = Uuid::new_v4();
    let node_a = Uuid::new_v4();
    let node_b = Uuid::new_v4();

    let current = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node_a,
        node_name: "node-a".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 2,
        phase_version: 7,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });

    let lower_epoch = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: (now + chrono::Duration::seconds(30)).to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node_b,
        node_name: "node-b".to_string(),
        slot_ids: vec![2],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 1,
        phase_version: 99,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    assert!(
        !should_accept_incoming_workload_value_for_tests(&current, &lower_epoch),
        "lower epoch must not override current assignment"
    );

    let same_epoch_lower_phase = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: (now + chrono::Duration::seconds(30)).to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node_b,
        node_name: "node-b".to_string(),
        slot_ids: vec![2],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 2,
        phase_version: 6,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    assert!(
        !should_accept_incoming_workload_value_for_tests(&current, &same_epoch_lower_phase),
        "lower phase version must not override newer lifecycle state"
    );

    let higher_epoch = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node_b,
        node_name: "node-b".to_string(),
        slot_ids: vec![2],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 3,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    assert!(
        should_accept_incoming_workload_value_for_tests(&current, &higher_epoch),
        "higher assignment epoch should win regardless of state rank"
    );
}

#[test]
fn select_best_workload_value_ignores_stale_timestamp_when_phase_is_older() {
    let now = Utc::now();
    let id = Uuid::new_v4();
    let node = Uuid::new_v4();

    let running_newer_phase = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: now.to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node,
        node_name: "node".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 4,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });

    let stale_pending_later_timestamp = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: (now + chrono::Duration::seconds(45)).to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: node,
        node_name: "node".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 3,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });

    let chosen = select_best_workload_value(&[
        stale_pending_later_timestamp.clone(),
        running_newer_phase.clone(),
    ])
    .expect("best value");

    assert_eq!(chosen.state, WorkloadPhase::Running);
    assert_eq!(chosen.phase_version, 4);
}

#[tokio::test]
async fn reconcile_stale_pending_input_does_not_repull_running_task() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let running = manager
        .start_workload(
            "stale-reconcile",
            "img",
            vec![],
            200,
            64 * 1_024 * 1_024,
            None,
        )
        .await
        .expect("start container");
    assert!(matches!(running.state, WorkloadPhase::Running));

    let pulls_before = mock_cm.pull_calls.lock().await.len();

    // Emulate a delayed reconcile worker spawned from an older Pending snapshot.
    let mut stale = running.clone();
    stale.state = WorkloadPhase::Pending;
    stale.phase_reason = None;
    stale.phase_progress = None;

    manager
        .reconcile_local_task(stale)
        .await
        .expect("stale reconcile should short-circuit on running state");

    let pulls_after = mock_cm.pull_calls.lock().await.len();
    assert_eq!(
        pulls_after, pulls_before,
        "stale pending reconcile should not trigger another image pull"
    );

    let refreshed = manager
        .load_spec(running.id)
        .await
        .expect("load refreshed task");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Running),
        "task should remain running after stale reconcile input"
    );
}

#[tokio::test]
async fn reconcile_local_tasks_does_not_duplicate_batch_launch_in_progress() {
    let attachment = Arc::new(BlockingAttachmentProvisioner::default());
    let (manager, scheduler, mock_cm, network_registry) =
        setup_manager_with_forwarding(None, Some(attachment.clone())).await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "race-net".to_string(),
        description: "batch launch race".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.47.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            spec.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .expect("upsert local network peer state");

    let request = WorkloadStartRequest {
        name: "launch-race".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let reconcile_manager = manager.clone();
    let attachment_for_wait = attachment.clone();
    let (launch_result, ()) = tokio::join!(
        async move { manager.start_workloads_batch(vec![request]).await },
        async move {
            attachment_for_wait.wait_for_first_attempt().await;
            reconcile_manager
                .reconcile_local_tasks()
                .await
                .expect("reconcile during launch should succeed");
            attachment_for_wait.release_first_attempt();
        }
    );

    let mut specs = launch_result.expect("batch launch should complete");
    assert_eq!(specs.len(), 1, "batch launch should still return one task");

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(
        created.len(),
        1,
        "reconcile must not create a duplicate container while the batch launch is in progress"
    );

    let task_spec = specs.remove(0);
    assert_eq!(task_spec.networks, vec![spec.id]);
}

#[tokio::test]
async fn begin_shutdown_waits_for_complete_local_launch_publication() {
    let attachment = Arc::new(BlockingAttachmentProvisioner::default());
    let (manager, scheduler, mock_cm, network_registry) =
        setup_manager_with_forwarding(None, Some(attachment.clone())).await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "shutdown-launch-net".to_string(),
        description: "shutdown launch barrier".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.48.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .expect("upsert local network peer state");

    let request = WorkloadStartRequest {
        name: "shutdown-launch".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![network.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let launch_manager = manager.clone();
    let shutdown_manager = manager.clone();
    let attachment_for_shutdown = attachment.clone();
    let (launch_result, ()) = tokio::join!(
        async move { launch_manager.start_workloads_batch(vec![request]).await },
        async move {
            attachment_for_shutdown.wait_for_first_attempt().await;
            let shutdown = shutdown_manager.begin_shutdown();
            tokio::pin!(shutdown);
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(50), &mut shutdown)
                    .await
                    .is_err(),
                "shutdown must wait until the accepted launch publishes its final state"
            );
            attachment_for_shutdown.release_first_attempt();
            tokio::time::timeout(std::time::Duration::from_secs(2), &mut shutdown)
                .await
                .expect("shutdown barrier should finish after launch publication");
        }
    );

    let specs = launch_result.expect("accepted launch should finish before shutdown");
    assert_eq!(specs.len(), 1);
    assert!(matches!(specs[0].state, WorkloadPhase::Running));
    assert_eq!(mock_cm.created.lock().await.len(), 1);
    assert!(matches!(
        manager
            .load_spec(specs[0].id)
            .await
            .expect("load fully published task")
            .state,
        WorkloadPhase::Running
    ));
    let error = manager
        .start_workload(
            "after-shutdown",
            "img",
            vec![],
            100,
            32 * 1_024 * 1_024,
            None,
        )
        .await
        .expect_err("closed admission must reject later launches");
    assert!(
        error
            .to_string()
            .contains("workload manager is shutting down")
    );
}

#[tokio::test]
async fn reconcile_running_task_restarts_when_container_is_missing() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));
    assert_eq!(mock_cm.created.lock().await.len(), 1);

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile should restart missing runtime");

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 2, "task runtime should be recreated");

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed spec");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Running),
        "task should converge back to running after restart"
    );
}

#[tokio::test]
async fn reconcile_running_task_marks_exited_when_container_exits_without_restart_policy() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));

    let instance_id = mock_cm
        .created
        .lock()
        .await
        .first()
        .cloned()
        .expect("instance id");

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.insert(
            instance_id.clone(),
            runtime_info_with_state(
                &instance_id,
                &format!("mantissa-{}", spec.id),
                "img",
                "Exited",
                "exited",
                false,
                0,
                Some(255),
                Some("exec format error"),
            ),
        );
    }

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile should mark terminal exit as exited");

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed spec");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Exited(255)),
        "task should transition to exited after terminal container exit"
    );
    assert_eq!(
        mock_cm.created.lock().await.len(),
        1,
        "task runtime should not be recreated for terminal exit without restart policy"
    );

    let slot_id = *spec.slot_ids.first().expect("task slot assignment");
    let snapshot = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("scheduler snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|entry| entry.slot_id == slot_id)
        .expect("slot entry");
    assert!(
        matches!(slot.state, SlotState::Free),
        "exited task should release its reserved slot"
    );
}

/// Only a confirmed exit consumes a retry and the persisted deadline gates its next launch.
#[tokio::test]
async fn reconcile_running_task_honors_durable_restart_limit_and_deadline() {
    use crate::store::local::runtime::WorkloadRestart;

    let (manager, scheduler, runtime, _) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(1, SlotCapacity::new(500, 128 << 20))])
        .await
        .expect("initialize restart capacity");
    let policy = WorkloadRestartPolicy {
        name: WorkloadRestartPolicyKind::OnFailure,
        max_retry_count: Some(1),
    };
    let original = manager
        .start_workload("retry-once", "image", vec![], 200, 64 << 20, Some(policy))
        .await
        .expect("launch workload with one retry");

    record_mock_exit(&runtime, 7).await;
    let mut pending = original.clone();
    manager
        .reconcile_recorded_running_task(&mut pending)
        .await
        .expect("schedule retry");
    let mut retry = WorkloadRestart::load(&manager.runtime.database, original.id)
        .expect("load durable restart")
        .expect("scheduled retry");

    assert_eq!(pending.state, WorkloadPhase::Pending);
    assert_eq!(pending.launch_attempt, original.launch_attempt + 1);
    assert_eq!(retry.retries, 1);
    assert_eq!(retry.previous_attempt, original.launch_attempt);

    retry.ready_at_ms = u64::MAX;
    retry
        .save(&manager.runtime.database, original.id)
        .expect("extend retry deadline fixture");
    manager
        .ensure_task_running(pending.clone())
        .await
        .expect("reconcile before deadline");

    assert_eq!(runtime.created.lock().await.len(), 1);

    retry.ready_at_ms = 0;
    retry
        .save(&manager.runtime.database, original.id)
        .expect("expire retry deadline fixture");
    manager
        .ensure_task_running(pending)
        .await
        .expect("launch after deadline");
    let restarted = manager
        .load_spec(original.id)
        .await
        .expect("load restarted workload");

    assert_eq!(restarted.state, WorkloadPhase::Running);
    assert_eq!(runtime.created.lock().await.len(), 2);

    record_mock_exit(&runtime, 13).await;
    manager
        .reconcile_local_task(restarted)
        .await
        .expect("reconcile exhausted retry");
    let finished = manager
        .load_spec(original.id)
        .await
        .expect("load terminal workload");

    assert_eq!(finished.state, WorkloadPhase::Exited(13));
    assert_eq!(runtime.created.lock().await.len(), 2);
}

/// A fenced VMM with no application result consumes one on-failure retry.
#[tokio::test]
async fn reconcile_running_microvm_retries_after_guest_control_is_lost() {
    let (manager, _scheduler, runtime, _) = setup_manager().await;
    let mut task = test_task_spec(&manager, "lost-guest-control");
    task.state = WorkloadPhase::Running;
    task.launch_attempt = 1;
    task.execution_platform = ExecutionPlatform::MicroVm;
    task.restart_policy = Some(WorkloadRestartPolicy {
        name: WorkloadRestartPolicyKind::OnFailure,
        max_retry_count: Some(1),
    });
    manager.persist_spec(&task).await.unwrap();

    let name = format!("mantissa-{}", task.id);
    let mut stopped = running_runtime_info("fenced-vmm", &name, &task.image);
    stopped.status = "dead".into();
    stopped.state = RuntimeStateInfo {
        raw_status: Some("dead".into()),
        running: Some(false),
        error: Some("Guest control unavailable after reconnect attempts".into()),
        ..Default::default()
    };
    runtime
        .inspect
        .lock()
        .await
        .insert(stopped.id.clone(), stopped.clone());
    *runtime.listed.lock().await = vec![stopped];

    manager.reconcile_local_runtime_inventory().await.unwrap();
    let mut pending = task.clone();
    manager
        .reconcile_recorded_running_task(&mut pending)
        .await
        .unwrap();

    let pending = manager.load_spec(task.id).await.unwrap();
    assert_eq!(pending.state, WorkloadPhase::Pending);
    assert_eq!(pending.launch_attempt, task.launch_attempt + 1);
    assert_eq!(
        pending.last_terminal_observed_launch,
        Some(task.launch_attempt)
    );
    let retry = manager
        .restart_for_launch(task.id, task.task_epoch, pending.launch_attempt)
        .unwrap()
        .expect("persisted retry after the loss of guest control");
    assert_eq!(retry.retries, 1);
}

/// A stale reconcile pass must honor the stored stop intent even after its retry is due.
#[tokio::test]
async fn reconcile_running_task_respects_stop_during_restart_backoff() {
    use crate::store::local::runtime::WorkloadRestart;

    let (manager, _scheduler, runtime, _) = setup_manager().await;
    let mut pending = test_task_spec(&manager, "stopping-before-retry");
    pending.launch_attempt = 2;
    pending.restart_policy = Some(WorkloadRestartPolicy {
        name: WorkloadRestartPolicyKind::Always,
        max_retry_count: None,
    });
    manager
        .persist_spec(&pending)
        .await
        .expect("save pending workload");
    let retry = WorkloadRestart {
        task_epoch: pending.task_epoch,
        previous_attempt: 1,
        retries: 1,
        ready_at_ms: 0,
    };
    retry
        .save(&manager.runtime.database, pending.id)
        .expect("save due retry");

    manager
        .request_workload_stop(pending.id)
        .await
        .expect("record operator stop");
    manager
        .ensure_task_running(pending.clone())
        .await
        .expect("reconcile stale pending attempt");
    let current = manager
        .load_spec(pending.id)
        .await
        .expect("load stopping workload");

    assert_eq!(current.state, WorkloadPhase::Stopping);
    assert!(runtime.created.lock().await.is_empty());
}

/// Makes inspect return a real exit for the most recently started mock container.
async fn record_mock_exit(runtime: &MockRuntimeBackend, code: i32) {
    let id = runtime
        .created
        .lock()
        .await
        .last()
        .cloned()
        .expect("started container");
    let mut inventory = runtime.inspect.lock().await;
    let info = inventory.get_mut(&id).expect("inspect started container");

    info.state.running = Some(false);
    info.state.raw_status = Some("exited".into());
    info.state.exit_code = Some(code);
}

#[tokio::test]
async fn reconcile_running_task_does_not_overwrite_newer_failed_state() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }

    let mut failed = manager
        .load_spec(spec.id)
        .await
        .expect("load running task before failure");
    failed.phase_version = failed.phase_version.saturating_add(1);
    failed.state = WorkloadPhase::Failed;
    failed.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&failed)
        .await
        .expect("persist newer failed task state");

    let mut stale_running = spec.clone();
    stale_running.state = WorkloadPhase::Running;

    let short_circuit = manager
        .reconcile_recorded_running_task(&mut stale_running)
        .await
        .expect("reconcile stale running task");
    assert!(
        short_circuit,
        "reconcile should short-circuit after detecting newer terminal state"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed task after stale reconcile");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Failed),
        "newer failed state should not be overwritten by stale running reconcile"
    );
    assert_eq!(
        mock_cm.created.lock().await.len(),
        1,
        "stale reconcile should not recreate runtime after terminal failure"
    );
}

#[tokio::test]
async fn reconcile_running_task_keeps_running_when_list_finds_container() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));
    assert_eq!(mock_cm.created.lock().await.len(), 1);

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }
    {
        let mut listed = mock_cm.listed.lock().await;
        listed.clear();
        listed.push(running_runtime_info(
            "container-0",
            &format!("mantissa-{}", spec.id),
            "img",
        ));
    }

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile should keep running task");

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 1, "task runtime should not be recreated");

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed spec");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Running),
        "task should remain running when runtime listing confirms container"
    );
}

#[tokio::test]
async fn reconcile_running_task_executes_liveness_probe_once_per_interval() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let mut probed = manager.load_spec(spec.id).await.expect("load running task");
    probed.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Exec,
        command: vec!["/bin/check".to_string(), "--ready".to_string()],
        port: 0,
        path: None,
        interval_ms: 60_000,
        timeout_ms: 750,
        failure_threshold: 2,
        start_period_ms: 0,
    });
    manager
        .persist_spec(&probed)
        .await
        .expect("persist liveness probe");

    let mut first = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task for first probe");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut first)
        .await
        .expect("reconcile first liveness probe");
    assert!(
        short_circuit,
        "healthy liveness probe should keep task running"
    );

    let exec_calls = mock_cm.exec_calls.lock().await.clone();
    assert_eq!(
        exec_calls.len(),
        1,
        "first reconcile should execute probe once"
    );
    assert_eq!(exec_calls[0].0, "container-0");
    assert_eq!(
        exec_calls[0].1,
        vec!["/bin/check".to_string(), "--ready".to_string()]
    );
    assert_eq!(exec_calls[0].2, Some(std::time::Duration::from_millis(750)));

    let entry = manager
        .local_state
        .liveness_probes
        .lock()
        .await
        .get(&spec.id)
        .copied()
        .expect("cached liveness entry");
    assert_eq!(entry.launch_attempt, first.launch_attempt);
    assert_eq!(entry.consecutive_failures, 0);

    let mut second = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task for cached probe");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut second)
        .await
        .expect("reconcile cached liveness probe");
    assert!(
        short_circuit,
        "cached healthy probe should keep task running"
    );
    assert_eq!(
        mock_cm.exec_calls.lock().await.len(),
        1,
        "probe interval cache should suppress an immediate second exec"
    );
}

#[tokio::test]
async fn reconcile_running_task_executes_http_liveness_probe_without_container_exec() {
    let (manager, scheduler, mock_cm, network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http liveness listener");
    let port = listener.local_addr().expect("listener addr").port();
    let network_id = Uuid::new_v4();
    let server = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut stream, _) = listener.accept().await.expect("accept http probe");
        let mut buf = [0u8; 256];
        let _ = stream.read(&mut buf).await;
        stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .await
            .expect("write probe response");
    });

    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(spec.id, network_id),
            task_id: spec.id,
            node_id: manager.local_node_id,
            instance_id: "container-0".to_string(),
            network_id,
            task_updated_at: Some(Utc::now().to_rfc3339()),
            requested_ip: Some("127.0.0.1".to_string()),
            assigned_ip: Some("127.0.0.1".to_string()),
            mac: Some("02:11:22:33:44:55".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: None,
            template_name: None,
        }))
        .await
        .expect("insert local attachment target");

    let mut probed = manager.load_spec(spec.id).await.expect("load running task");
    probed.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Http,
        command: Vec::new(),
        port,
        path: Some("/".to_string()),
        interval_ms: 60_000,
        timeout_ms: 1_000,
        failure_threshold: 2,
        start_period_ms: 0,
    });
    manager
        .persist_spec(&probed)
        .await
        .expect("persist http liveness probe");

    let mut working = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut working)
        .await
        .expect("reconcile http liveness probe");
    assert!(
        short_circuit,
        "healthy http liveness probe should keep task running"
    );
    assert!(
        mock_cm.exec_calls.lock().await.is_empty(),
        "http liveness should not use container exec"
    );
    server.await.expect("join http probe server");
}

#[tokio::test]
async fn reconcile_running_task_executes_tcp_liveness_probe_without_container_exec() {
    let (manager, scheduler, mock_cm, network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp liveness listener");
    let port = listener.local_addr().expect("listener addr").port();
    let network_id = Uuid::new_v4();

    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(spec.id, network_id),
            task_id: spec.id,
            node_id: manager.local_node_id,
            instance_id: "container-0".to_string(),
            network_id,
            task_updated_at: Some(Utc::now().to_rfc3339()),
            requested_ip: Some("127.0.0.1".to_string()),
            assigned_ip: Some("127.0.0.1".to_string()),
            mac: Some("02:11:22:33:44:66".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: None,
            template_name: None,
        }))
        .await
        .expect("insert local attachment target");

    let mut probed = manager.load_spec(spec.id).await.expect("load running task");
    probed.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Tcp,
        command: Vec::new(),
        port,
        path: None,
        interval_ms: 60_000,
        timeout_ms: 1_000,
        failure_threshold: 2,
        start_period_ms: 0,
    });
    manager
        .persist_spec(&probed)
        .await
        .expect("persist tcp liveness probe");

    let mut working = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut working)
        .await
        .expect("reconcile tcp liveness probe");
    assert!(
        short_circuit,
        "healthy tcp liveness probe should keep task running"
    );
    assert!(
        mock_cm.exec_calls.lock().await.is_empty(),
        "tcp liveness should not use container exec"
    );
    drop(listener);
}

#[tokio::test]
async fn reconcile_running_task_skips_liveness_probe_during_start_period() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let mut probed = manager.load_spec(spec.id).await.expect("load running task");
    probed.updated_at = Utc::now().to_rfc3339();
    probed.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Exec,
        command: vec!["/bin/check".to_string()],
        port: 0,
        path: None,
        interval_ms: 0,
        timeout_ms: 500,
        failure_threshold: 1,
        start_period_ms: 60_000,
    });
    manager
        .persist_spec(&probed)
        .await
        .expect("persist liveness probe");

    let mut working = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut working)
        .await
        .expect("reconcile running task inside start period");
    assert!(short_circuit, "start period should keep task running");
    assert!(
        mock_cm.exec_calls.lock().await.is_empty(),
        "start period should suppress local exec probes"
    );
    assert!(
        manager
            .local_state
            .liveness_probes
            .lock()
            .await
            .get(&spec.id)
            .is_none(),
        "start period should not create a cached probe entry before the first probe runs"
    );
}

#[tokio::test]
async fn reconcile_running_task_restarts_after_liveness_threshold_failures() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let mut probed = manager.load_spec(spec.id).await.expect("load running task");
    probed.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Exec,
        command: vec!["/bin/check".to_string()],
        port: 0,
        path: None,
        interval_ms: 0,
        timeout_ms: 500,
        failure_threshold: 2,
        start_period_ms: 0,
    });
    manager
        .persist_spec(&probed)
        .await
        .expect("persist liveness probe");

    {
        let mut results = mock_cm.exec_results.lock().await;
        results.push_back(Ok(RuntimeExecResult { exit_code: Some(7) }));
        results.push_back(Ok(RuntimeExecResult { exit_code: Some(7) }));
    }

    let mut first = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task for first failure");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut first)
        .await
        .expect("reconcile first liveness failure");
    assert!(
        short_circuit,
        "task should remain running until the failure threshold is reached"
    );

    let after_first = manager
        .load_spec(spec.id)
        .await
        .expect("load task after first liveness failure");
    assert_eq!(after_first.state, WorkloadPhase::Running);
    assert_eq!(
        manager
            .local_state
            .liveness_probes
            .lock()
            .await
            .get(&spec.id)
            .map(|entry| entry.consecutive_failures),
        Some(1),
        "first failure should be cached for threshold accounting"
    );

    let mut second = manager
        .load_spec(spec.id)
        .await
        .expect("reload running task for threshold failure");
    let short_circuit = manager
        .reconcile_recorded_running_task(&mut second)
        .await
        .expect("reconcile threshold liveness failure");
    assert!(
        !short_circuit,
        "threshold failure should hand control back to the pending restart path"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load task after threshold failure");
    assert_eq!(refreshed.state, WorkloadPhase::Pending);
    assert_eq!(
        refreshed.phase_reason.as_deref(),
        Some("liveness probe exited with status code 7")
    );
    assert_eq!(
        refreshed.last_terminal_observed_launch,
        Some(refreshed.launch_attempt),
        "threshold failure should record a terminal observation for the current launch"
    );
    assert!(
        manager
            .local_state
            .local_instances
            .lock()
            .await
            .get(&spec.id)
            .is_none(),
        "threshold failure should evict the cached local instance id"
    );
    assert!(
        manager
            .local_state
            .liveness_probes
            .lock()
            .await
            .get(&spec.id)
            .is_none(),
        "threshold failure should clear cached liveness accounting"
    );
    assert_eq!(
        mock_cm.stopped.lock().await.as_slice(),
        ["container-0"],
        "threshold failure should stop the unhealthy container before restart"
    );
}

#[tokio::test]
async fn reconcile_running_task_retries_create_after_stale_name_conflict() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));
    assert_eq!(mock_cm.created.lock().await.len(), 1);

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }
    {
        let mut errors = mock_cm.create_errors.lock().await;
        errors.push_back(RuntimeError::backend(Some(409), "name already in use"));
    }

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile should recover from stale name conflict");

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(
        created.len(),
        2,
        "task runtime should be recreated after retry"
    );

    let refreshed = manager
        .load_spec(spec.id)
        .await
        .expect("load refreshed spec");
    assert!(
        matches!(refreshed.state, WorkloadPhase::Running),
        "task should converge back to running after retry"
    );
}

#[tokio::test]
async fn reconcile_local_tasks_uses_runtime_inventory_for_running_tasks() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    assert!(matches!(spec.state, WorkloadPhase::Running));

    {
        let mut listed = mock_cm.listed.lock().await;
        listed.clear();
        listed.push(running_runtime_info(
            "runtime-container-1",
            &format!("mantissa-{}", spec.id),
            "img",
        ));
    }
    mock_cm.inspect_calls.lock().await.clear();
    mock_cm.list_scopes.lock().await.clear();

    manager
        .reconcile_local_tasks()
        .await
        .expect("reconcile local tasks");

    let inspect_calls = mock_cm.inspect_calls.lock().await.clone();
    assert!(
        inspect_calls.is_empty(),
        "running tasks present in runtime inventory should not trigger inspect"
    );
    assert_eq!(
        *mock_cm.list_scopes.lock().await,
        vec![RuntimeListScope::WorkloadsAndChecks],
        "adoption and running-task repair must share one workload listing"
    );
}

/// Selecting autoscale policies must not inspect replicas that will not be sampled.
#[tokio::test]
async fn service_replica_metadata_defers_runtime_inspection_until_sampling() {
    let (manager, _scheduler, runtime, _network_registry) = setup_manager().await;
    let mut selected = test_task_spec(&manager, "selected");
    let mut excluded = test_task_spec(&manager, "excluded");
    for (spec, template) in [(&mut selected, "autoscaled"), (&mut excluded, "fixed")] {
        spec.state = WorkloadPhase::Running;
        spec.owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "service", template, 1,
        )));
        manager
            .persist_spec(spec)
            .await
            .expect("persist service replica");
        let name = format!("mantissa-{}", spec.id);
        runtime.inspect.lock().await.insert(
            name.clone(),
            running_runtime_info(&format!("runtime-{}", spec.id), &name, &spec.image),
        );
    }

    let replicas = manager
        .list_local_running_service_replicas()
        .await
        .expect("list cached replicas");
    assert_eq!(replicas.len(), 2);
    assert!(runtime.inspect_calls.lock().await.is_empty());

    let eligible = replicas
        .into_iter()
        .filter(|replica| replica.template_name == "autoscaled")
        .collect();
    manager
        .sample_local_service_replicas_usage(eligible)
        .await
        .expect("sample eligible replicas");
    assert_eq!(
        *runtime.inspect_calls.lock().await,
        vec![format!("mantissa-{}", selected.id)]
    );
}

/// Local cleanup must release unused local slots while retaining another coordinator's reservation.
#[tokio::test]
async fn reconcile_local_slot_reservations_releases_stale_local_slots() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_a = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let slot_b = SlotSpec::new(2, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let remote_slot = SlotSpec::new(3, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let initial = scheduler
        .init_slots(vec![slot_a.clone(), slot_b.clone(), remote_slot.clone()])
        .await
        .expect("init slots");

    let remote_owner = Uuid::new_v4();
    scheduler
        .reserve_slots(
            initial.version,
            vec![SlotReservationRequest {
                slot_id: remote_slot.slot_id,
                owner: remote_owner,
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .expect("reserve remote coordinator's slot");

    let running = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    assert_eq!(
        running.slot_ids.len(),
        1,
        "expected one active slot reservation"
    );
    let active_slot = running.slot_ids[0];
    let stale_slot = if active_slot == slot_a.slot_id {
        slot_b.slot_id
    } else {
        slot_a.slot_id
    };

    let before = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("snapshot before stale reserve");
    scheduler
        .reserve_slots(
            before.version,
            vec![SlotReservationRequest {
                slot_id: stale_slot,
                owner: manager.local_node_id,
                task_id: Some(Uuid::new_v4()),
                group_id: None,
            }],
        )
        .await
        .expect("reserve stale slot");

    let snapshot_with_stale = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("snapshot with stale slot");
    let local_reserved_before = snapshot_with_stale
        .slots
        .iter()
        .filter(|slot| {
            matches!(
                slot.state,
                SlotState::Reserved(ref reservation) if reservation.owner == manager.local_node_id
            )
        })
        .count();
    assert_eq!(
        local_reserved_before, 2,
        "expected stale extra local reservation"
    );

    manager
        .reconcile_local_slot_reservations()
        .await
        .expect("reconcile local slot reservations");

    let after = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("snapshot after reconcile");
    let local_reserved_after = after
        .slots
        .iter()
        .filter(|slot| {
            matches!(
                slot.state,
                SlotState::Reserved(ref reservation) if reservation.owner == manager.local_node_id
            )
        })
        .count();
    assert_eq!(
        local_reserved_after, 1,
        "stale local reservation should be released"
    );

    let stale_state = after
        .slots
        .iter()
        .find(|slot| slot.slot_id == stale_slot)
        .map(|slot| slot.state.clone())
        .expect("stale slot present");
    assert!(matches!(stale_state, SlotState::Free));

    let remote_state = after
        .slots
        .iter()
        .find(|slot| slot.slot_id == remote_slot.slot_id)
        .map(|slot| &slot.state)
        .expect("remote coordinator's slot present");
    assert!(matches!(
        remote_state,
        SlotState::Reserved(reservation)
            if reservation.owner == remote_owner && reservation.task_id.is_none()
    ));
}

#[tokio::test]
async fn reconcile_local_slot_reservations_demotes_conflicting_local_task_claims() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let winner = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start winner container");
    let contested_slot = winner.slot_ids[0];

    let now = Utc::now().to_rfc3339();
    let loser_id = Uuid::new_v4();
    let loser = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: loser_id,
        name: "svc-loser".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now,
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "node".to_string(),
        slot_ids: vec![contested_slot],
        slot_id: Some(contested_slot),
        cpu_millis: 200,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 3,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&loser).await.expect("persist loser");

    manager
        .reconcile_local_slot_reservations()
        .await
        .expect("reconcile local slot reservations");

    if let Ok(updated_loser) = manager.load_spec(loser_id).await {
        assert!(
            matches!(
                updated_loser.state,
                WorkloadPhase::Stopping | WorkloadPhase::Stopped
            ),
            "conflicting local task should be demoted for draining"
        );
        assert!(
            updated_loser.slot_ids.is_empty(),
            "demoted conflicting task should no longer claim scheduler slots"
        );
        assert!(
            updated_loser.gpu_device_ids.is_empty(),
            "demoted conflicting task should no longer claim scheduler gpus"
        );
    }

    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let state = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == contested_slot)
        .map(|slot| slot.state.clone())
        .expect("contested slot present");
    match state {
        SlotState::Reserved(reservation) => {
            assert_eq!(reservation.owner, manager.local_node_id);
            assert_eq!(
                reservation.task_id,
                Some(winner.id),
                "slot reservation should remain attached to deterministic winner"
            );
        }
        SlotState::Leased(_) => {
            panic!("conflicted slot should not remain in a lease-only state after reconcile")
        }
        SlotState::Free => panic!("conflicted slot should remain reserved by winner"),
    }
}

#[tokio::test]
async fn start_workload_reserves_multiple_slots_when_needed() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_a = SlotSpec::new(1, SlotCapacity::new(200, 64 * 1_024 * 1_024));
    let slot_b = SlotSpec::new(2, SlotCapacity::new(200, 64 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_a.clone(), slot_b.clone()])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 400, 128 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    assert_eq!(spec.slot_ids.len(), 2);
    assert!(spec.slot_ids.contains(&slot_a.slot_id));
    assert!(spec.slot_ids.contains(&slot_b.slot_id));

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 1);
}

#[tokio::test]
async fn request_task_stop_releases_slot_and_clears_resources() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    assert!(matches!(requested.state, WorkloadPhase::Stopping));

    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");

    assert!(manager.inspect_workload(spec.id).await.is_err());

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 1);
    let stopped_list = mock_cm.stopped.lock().await.clone();
    assert_eq!(stopped_list.len(), 1);
}

#[tokio::test]
async fn request_task_stop_uses_task_termination_grace_period() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    spec.termination_grace_period_secs = Some(42);
    manager.persist_spec(&spec).await.expect("persist update");

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");

    let stop_timeouts = mock_cm.stop_timeouts.lock().await.clone();
    assert_eq!(stop_timeouts.len(), 1);
    let stop_timeout = stop_timeouts[0].expect("stop timeout");
    assert!(stop_timeout <= std::time::Duration::from_secs(42));
    assert!(stop_timeout > std::time::Duration::from_secs(41));
}

#[tokio::test]
async fn request_task_stop_uses_drain_task_stop_timeout_override() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    spec.termination_grace_period_secs = Some(42);
    manager.persist_spec(&spec).await.expect("persist update");
    set_local_drain_requested(&manager, true, Some(3)).await;

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");

    let stop_timeouts = mock_cm.stop_timeouts.lock().await.clone();
    assert_eq!(stop_timeouts.len(), 1);
    let stop_timeout = stop_timeouts[0].expect("stop timeout");
    assert!(stop_timeout <= std::time::Duration::from_secs(3));
    assert!(stop_timeout > std::time::Duration::from_secs(2));
}

#[tokio::test]
async fn request_task_stop_runs_pre_stop_hook_with_shared_shutdown_budget() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    spec.termination_grace_period_secs = Some(5);
    spec.pre_stop_command = Some(vec!["/bin/sh".into(), "-c".into(), "sleep 1".into()]);
    manager.persist_spec(&spec).await.expect("persist update");

    *mock_cm.exec_delay.lock().await = Some(std::time::Duration::from_secs(2));

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");

    let exec_calls = mock_cm.exec_calls.lock().await.clone();
    assert_eq!(exec_calls.len(), 1);
    assert_eq!(
        exec_calls[0].1,
        vec![
            "/bin/sh".to_string(),
            "-c".to_string(),
            "sleep 1".to_string()
        ]
    );
    let exec_timeout = exec_calls[0].2.expect("pre-stop timeout");
    assert!(exec_timeout <= std::time::Duration::from_secs(5));
    assert!(exec_timeout > std::time::Duration::from_secs(4));

    let stop_timeouts = mock_cm.stop_timeouts.lock().await.clone();
    assert_eq!(stop_timeouts.len(), 1);
    let stop_timeout = stop_timeouts[0].expect("stop timeout");
    assert!(stop_timeout < std::time::Duration::from_secs(5));
    assert!(stop_timeout >= std::time::Duration::from_secs(2));
}

#[tokio::test]
async fn request_task_stop_continues_after_pre_stop_hook_failure() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    spec.pre_stop_command = Some(vec!["/bin/false".into()]);
    manager.persist_spec(&spec).await.expect("persist update");

    mock_cm
        .exec_results
        .lock()
        .await
        .push_back(Err(RuntimeError::OperationFailed("boom".into())));

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");

    let exec_calls = mock_cm.exec_calls.lock().await.clone();
    assert_eq!(exec_calls.len(), 1);
    let stopped = mock_cm.stopped.lock().await.clone();
    assert_eq!(stopped.len(), 1);
}

#[tokio::test]
async fn reconcile_inventory_uses_drain_stop_timeout_for_unowned_runtime() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    set_local_drain_requested(&manager, true, Some(4)).await;

    {
        let mut listed = mock_cm.listed.lock().await;
        listed.clear();
        listed.push(running_runtime_info(
            &format!("runtime-{}", spec.id),
            &format!("mantissa-{}", spec.id),
            "img",
        ));
    }

    let mut remote_spec = spec.clone();
    remote_spec.node_id = Uuid::new_v4();
    remote_spec.node_name = "other-node".to_string();
    remote_spec.updated_at = (Utc::now() - chrono::Duration::seconds(10)).to_rfc3339();
    manager
        .persist_spec(&remote_spec)
        .await
        .expect("persist remote ownership");

    manager
        .reconcile_local_runtime_inventory()
        .await
        .expect("reconcile inventory");

    let stop_timeouts = mock_cm.stop_timeouts.lock().await.clone();
    assert_eq!(stop_timeouts.len(), 1);
    assert_eq!(stop_timeouts[0], Some(std::time::Duration::from_secs(4)));
}

/// A duplicate label on another backend cannot replace the instance owned by the saved assignment.
#[tokio::test]
async fn reconcile_inventory_preserves_the_assigned_backend() {
    let (mut manager, _scheduler, expected, _network_registry) = setup_manager().await;
    let other = Arc::new(MockRuntimeBackend::default());
    manager.runtime.runtime_set = RuntimeSet::new([
        (
            "mock",
            expected.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
        ),
        (
            "other",
            other.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
        ),
    ])
    .expect("register independent drivers");
    let mut spec = test_task_spec(&manager, "assigned-backend");
    let (_, _, mut assignment) = crate::workload::execution::test_execution_metadata();
    assignment.platform = None;
    assignment.contract.backend_kind = "mock".into();
    assignment.resources = assignment
        .contract
        .overhead
        .reserve(spec.cpu_millis, spec.memory_bytes, false)
        .expect("reserve test resources");
    spec.execution_assignment = Some(assignment);
    spec.state = WorkloadPhase::Running;
    manager
        .persist_spec(&spec)
        .await
        .expect("persist assigned workload");
    let name = format!("mantissa-{}", spec.id);
    expected
        .listed
        .lock()
        .await
        .push(running_runtime_info("expected", &name, &spec.image));
    other
        .listed
        .lock()
        .await
        .push(running_runtime_info("unexpected", &name, &spec.image));

    manager
        .reconcile_local_runtime_inventory()
        .await
        .expect("recover assigned runtime");

    assert_eq!(
        manager
            .local_state
            .local_instances
            .lock()
            .await
            .get(&spec.id),
        Some(&RuntimeInstanceRef::new("mock", "expected"))
    );
}

/// Inventory adoption must not race a task workflow that is stopping or replacing its runtime.
#[tokio::test]
async fn reconcile_inventory_skips_tasks_with_an_active_reconcile() {
    let (manager, _scheduler, mock_runtime, _network_registry) = setup_manager().await;
    let mut spec = test_task_spec(&manager, "guarded-inventory-adoption");
    spec.state = WorkloadPhase::Running;
    manager.persist_spec(&spec).await.expect("persist task");

    mock_runtime.listed.lock().await.push(running_runtime_info(
        "guarded-runtime",
        &format!("mantissa-{}", spec.id),
        &spec.image,
    ));
    let reconcile_guard = manager
        .try_begin_reconcile(spec.id)
        .await
        .expect("claim task reconcile");

    manager
        .reconcile_local_runtime_inventory()
        .await
        .expect("scan guarded runtime inventory");
    assert!(
        !manager
            .local_state
            .local_instances
            .lock()
            .await
            .contains_key(&spec.id),
        "inventory must not adopt a runtime owned by another task workflow"
    );

    drop(reconcile_guard);
    manager
        .reconcile_local_runtime_inventory()
        .await
        .expect("adopt runtime after task reconcile ends");
    assert!(
        manager
            .local_state
            .local_instances
            .lock()
            .await
            .contains_key(&spec.id),
        "the next inventory pass must adopt the still-running instance"
    );
}

/// Keeps a service address reserved during a guest outage and republishes it after repair.
#[tokio::test]
async fn reconcile_inventory_restores_microvm_service_traffic_after_guest_reconnect() {
    let (manager, _scheduler, runtime, networks) = setup_manager().await;
    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "guest-service".into(),
        description: String::new(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.53.0.0/24".into(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: Vec::new(),
    });
    networks.upsert_spec(network.clone()).await.unwrap();
    networks
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            &manager.local_node_name,
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .unwrap();

    let mut task = test_task_spec(&manager, "guest-service-backend");
    task.state = WorkloadPhase::Running;
    task.launch_attempt = 1;
    task.execution_platform = ExecutionPlatform::MicroVm;
    task.networks = vec![network.id];
    task.owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
        "guest-service",
        "backend",
        1,
    )));
    manager.persist_spec(&task).await.unwrap();

    let name = format!("mantissa-{}", task.id);
    let live = running_runtime_info("guest-service-runtime", &name, &task.image);
    runtime
        .inspect
        .lock()
        .await
        .insert(live.id.clone(), live.clone());
    let runtime_ref = RuntimeInstanceRef::new("mock", &live.id);
    manager
        .ensure_runtime_attachments(task.id, &runtime_ref, &task.networks, task.service_owner())
        .await
        .unwrap();
    manager
        .ensure_task_service_traffic_ready(task.id)
        .await
        .unwrap();
    let initial = networks.list_attachments_for_task(task.id).unwrap();
    let [initial] = initial.as_slice() else {
        panic!("expected one attachment for the running service");
    };
    assert!(initial.is_ready() && initial.traffic_published);

    let mut unreachable = live.clone();
    unreachable.status = "unknown".into();
    unreachable.state.raw_status = Some("unknown".into());
    unreachable.state.running = None;
    *runtime.listed.lock().await = vec![unreachable];

    manager.reconcile_local_runtime_inventory().await.unwrap();

    let withdrawn = networks.list_attachments_for_task(task.id).unwrap();
    let [withdrawn] = withdrawn.as_slice() else {
        panic!("the outage must retain the service attachment");
    };
    assert_eq!(withdrawn.state, NetworkAttachmentState::Error);
    assert!(!withdrawn.traffic_published);
    assert_eq!(withdrawn.assigned_ip, initial.assigned_ip);
    assert!(runtime.removed.lock().await.is_empty());

    *runtime.listed.lock().await = vec![live];
    manager.reconcile_local_runtime_inventory().await.unwrap();

    let recovered = networks.list_attachments_for_task(task.id).unwrap();
    let [recovered] = recovered.as_slice() else {
        panic!("expected one attachment after reconnecting to the guest");
    };
    assert!(recovered.is_ready() && recovered.traffic_published);
    assert_eq!(recovered.instance_id, initial.instance_id);
    assert_eq!(recovered.assigned_ip, initial.assigned_ip);
    assert!(runtime.removed.lock().await.is_empty());
}

#[tokio::test]
async fn request_task_stop_uses_container_name_when_cache_missing() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .local_state
        .local_instances
        .lock()
        .await
        .remove(&spec.id);

    spec.state = WorkloadPhase::Running;
    manager.persist_spec(&spec).await.expect("persist update");

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop");
    assert!(matches!(requested.state, WorkloadPhase::Stopping));
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile requested stop");
}

#[tokio::test]
async fn request_task_stop_is_idempotent_while_stopping() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.phase_version = spec.phase_version.saturating_add(1);
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    mock_cm.stopped.lock().await.clear();

    let current = manager
        .request_workload_stop(spec.id)
        .await
        .expect("idempotent stop");
    assert!(matches!(current.state, WorkloadPhase::Stopping));
    assert!(
        mock_cm.stopped.lock().await.is_empty(),
        "stop should not invoke runtime stop again when task is already stopping"
    );
}

/// After replica replacement the original plan can still name the worker.
/// The next turn must use the current copies even if all three moved away.
#[tokio::test]
async fn session_placement_requires_an_active_workspace_copy() -> Result<()> {
    let (manager, _scheduler, _runtime, _networks) = setup_manager().await;
    let volume = create_ready_replicated_volume(&manager, "repo").await;
    let mut request = standalone_volume_task_request(&volume, "/workspace");
    request.execution_platform = ExecutionPlatform::MicroVm;
    request.isolation_mode = crate::workload::model::IsolationMode::Sandboxed;
    request.target_node = Some(manager.local_node_id);

    let registry = &manager.volumes.volume_registry;
    let mut group = registry
        .get_group_status(volume.id)?
        .expect("ready workspace");
    assert!(group.copy_node_ids.contains(&manager.local_node_id));

    group.committed_index += 1;
    group.control_revision += 1;
    group
        .copy_node_ids
        .retain(|node| *node != manager.local_node_id);
    group.copy_node_ids.push(Uuid::new_v4());
    group.voter_node_ids.clone_from(&group.copy_node_ids);
    registry.upsert_group_status(group).await?;

    let error = manager
        .check_session_placement(request)
        .await
        .expect_err("worker no longer has the workspace");
    let message = error.to_string();
    assert!(message.contains("no active copy"), "{message}");

    assert!(message.contains("repo"), "missing volume name in {message}");
    assert!(
        message.contains("/workspace"),
        "missing target in {message}"
    );

    Ok(())
}

/// Once a guest may have received its input, losing the writer must leave
/// a terminal result even if the worker has yet to publish Running.
#[tokio::test]
async fn agent_volume_loss_cannot_replay_a_prompt() -> Result<()> {
    let (manager, scheduler, _runtime, _networks) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await?;

    for phase in [WorkloadPhase::Creating, WorkloadPhase::Running] {
        let mut task = test_task_spec(&manager, "review");
        let mut agent = WorkloadAgentRunMetadata::new(Uuid::new_v4(), "session", task.id);
        agent.bound_node_id = Some(manager.local_node_id);
        task.owner = Some(WorkloadOwner::AgentRun(agent));
        task.execution_platform = ExecutionPlatform::MicroVm;
        task.state = phase.clone();
        task.launch_attempt = 1;
        manager.persist_spec(&task).await?;

        let error = manager
            .mark_task_volume_unavailable(task.clone(), anyhow!("workspace lost quorum"))
            .await;
        let saved = manager.load_spec(task.id).await?;

        assert_eq!(saved.state, WorkloadPhase::Failed, "{phase:?}: {error:#}");
        assert_eq!(saved.phase_reason.as_deref(), Some("workspace lost quorum"));
        assert_eq!(
            saved.last_terminal_observed_launch,
            Some(task.launch_attempt)
        );
    }

    Ok(())
}

/// A delayed volume failure cannot undo an operator's stop request.
#[tokio::test]
async fn volume_failure_does_not_overwrite_concurrent_stop() {
    let (manager, scheduler, _mock_runtime, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let running = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    let stopping = manager
        .request_workload_stop(running.id)
        .await
        .expect("record concurrent stop");

    let _error = manager
        .mark_task_volume_unavailable(running.clone(), anyhow!("replica quorum was lost"))
        .await;
    let saved = manager
        .load_spec(running.id)
        .await
        .expect("load task after stale volume failure");
    assert_eq!(saved.state, WorkloadPhase::Stopping);
    assert_eq!(saved.phase_version, stopping.phase_version);

    manager
        .reconcile_requested_stop(running.id)
        .await
        .expect("finish the preserved stop request");
    assert!(
        manager.load_spec(running.id).await.is_err(),
        "the preserved stop request must remove the task row"
    );
}

#[tokio::test]
async fn reconcile_requested_stop_removes_instance_less_stopping_task() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let slot_id = slot_spec.slot_id;
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");
    let persisted = manager
        .load_spec(spec.id)
        .await
        .expect("load persisted stopping task");
    assert!(
        matches!(persisted.state, WorkloadPhase::Stopping),
        "manual test setup should persist a stopping task before explicit cleanup"
    );

    manager
        .local_state
        .local_instances
        .lock()
        .await
        .remove(&spec.id);
    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    manager
        .reconcile_requested_stop(spec.id)
        .await
        .expect("finish stop cleanup");

    let snapshot = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(spec.id))
        .expect("raw task snapshot after explicit stop cleanup")
        .expect("explicit stop cleanup should leave a durable removal record");
    assert_eq!(
        select_removed_task_epoch(snapshot.as_slice()),
        Some(spec.task_epoch),
        "explicit stop cleanup should prevent stale task state from restoring the task"
    );
    assert!(
        manager.load_spec(spec.id).await.is_err(),
        "instance-less stopping task should be removed by explicit stop cleanup"
    );
    let snapshot = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("scheduler snapshot");
    let slot = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == slot_id)
        .expect("slot present after cleanup");
    assert!(
        matches!(slot.state, SlotState::Free),
        "instance-less stopping cleanup should also release the reserved slot"
    );
}

#[tokio::test]
async fn reconcile_requested_stop_treats_non_running_instance_as_instance_less() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.phase_version = spec.phase_version.saturating_add(1);
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    manager
        .local_state
        .local_instances
        .lock()
        .await
        .remove(&spec.id);

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    manager
        .reconcile_requested_stop(spec.id)
        .await
        .expect("finish stop cleanup");

    assert!(
        manager.load_spec(spec.id).await.is_err(),
        "non-running inspected containers should not block task-row removal"
    );
}

#[tokio::test]
async fn request_task_stop_only_updates_replicated_state() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    mock_cm.stopped.lock().await.clear();

    let requested = manager
        .request_workload_stop(spec.id)
        .await
        .expect("request stop transition");
    assert!(matches!(requested.state, WorkloadPhase::Stopping));
    assert!(
        mock_cm.stopped.lock().await.is_empty(),
        "request_task_stop should not invoke runtime stop directly"
    );

    let persisted = manager.load_spec(spec.id).await.expect("load spec");
    assert!(matches!(persisted.state, WorkloadPhase::Stopping));
}

#[tokio::test]
async fn reconcile_stopping_task_stops_immediately() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    mock_cm.stopped.lock().await.clear();

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile stopping task");
    assert_eq!(
        mock_cm.stopped.lock().await.len(),
        1,
        "reconcile should execute stop immediately for stopping tasks"
    );
}

#[tokio::test]
async fn reconcile_stopping_task_retries_after_grace_window() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.updated_at = (Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stale stopping state");

    mock_cm.stopped.lock().await.clear();

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile stale stopping task");
    assert_eq!(
        mock_cm.stopped.lock().await.len(),
        1,
        "reconcile should retry stop once stopping state is stale"
    );
}

#[tokio::test]
async fn reconcile_stopping_task_serializes_duplicate_stop_attempts() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.updated_at = (Utc::now() - chrono::Duration::seconds(30)).to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    {
        let mut delay = mock_cm.stop_delay.lock().await;
        *delay = Some(std::time::Duration::from_millis(200));
    }
    mock_cm.stopped.lock().await.clear();

    let (first, second) = tokio::join!(
        manager.reconcile_local_task(spec.clone()),
        manager.reconcile_local_task(spec.clone())
    );
    let outcomes = [first, second];
    assert_eq!(
        outcomes.iter().filter(|result| result.is_ok()).count(),
        1,
        "only the stop owner may report completion"
    );
    let deferred = outcomes
        .iter()
        .find_map(|result| result.as_ref().err())
        .expect("duplicate stop must report retryable in-progress state");
    assert!(deferred.to_string().contains("already in progress"));

    assert_eq!(
        mock_cm.stopped.lock().await.len(),
        1,
        "duplicate stop attempts should collapse into a single runtime stop call"
    );
}

#[tokio::test]
async fn reconcile_stopping_task_retries_after_stop_timeout() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.termination_grace_period_secs = Some(1);
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    *mock_cm.stop_delay.lock().await = Some(std::time::Duration::from_secs(2));

    let err = manager
        .reconcile_local_task(spec.clone())
        .await
        .expect_err("slow runtime stop should time out");
    assert!(
        err.to_string().contains("runtime stop timed out"),
        "expected bounded stop timeout, got: {err:#}"
    );

    let persisted = manager
        .load_spec(spec.id)
        .await
        .expect("load stopping task");
    assert!(matches!(persisted.state, WorkloadPhase::Stopping));

    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    *mock_cm.stop_delay.lock().await = None;
    manager
        .reconcile_local_task(persisted)
        .await
        .expect("retry stop after timeout");

    if let Ok(remaining) = manager.load_spec(spec.id).await {
        panic!(
            "task should be removed after stop retry succeeds, but remained in state {:?}",
            remaining.state
        );
    }
}

/// Retains the stop intent when removal times out so reconciliation can retry it.
#[tokio::test]
async fn reconcile_stopping_task_retries_after_remove_timeout() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut spec = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    spec.state = WorkloadPhase::Stopping;
    spec.termination_grace_period_secs = Some(1);
    spec.updated_at = Utc::now().to_rfc3339();
    manager
        .persist_spec(&spec)
        .await
        .expect("persist stopping state");

    *mock_cm.remove_delay.lock().await = Some(std::time::Duration::from_secs(2));

    let err = manager
        .reconcile_local_task(spec.clone())
        .await
        .expect_err("slow runtime remove should time out");
    assert!(
        err.chain()
            .any(|cause| cause.to_string().starts_with("runtime remove timed out")),
        "expected bounded remove timeout, got: {err:#}"
    );

    let persisted = manager
        .load_spec(spec.id)
        .await
        .expect("load stopping task");
    assert!(matches!(persisted.state, WorkloadPhase::Stopping));

    *mock_cm.remove_delay.lock().await = None;
    manager
        .reconcile_local_task(persisted)
        .await
        .expect("retry remove after timeout");

    if let Ok(remaining) = manager.load_spec(spec.id).await {
        panic!(
            "task should be removed after remove retry succeeds, but remained in state {:?}",
            remaining.state
        );
    }
}

#[tokio::test]
async fn list_tasks_respects_filters() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let running = manager
        .start_workload("running", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start running");

    let requested = manager
        .request_workload_stop(running.id)
        .await
        .expect("request stop running");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile stop running");

    let filter_running = TaskStateFilter::new([TaskStateKind::Running]);
    let running_tasks = manager
        .list_workloads(&filter_running)
        .await
        .expect("list running");
    assert!(running_tasks.is_empty());

    let filter_stopped = TaskStateFilter::new([TaskStateKind::Stopped]);
    let stopped_tasks = manager
        .list_workloads(&filter_stopped)
        .await
        .expect("list stopped");
    assert!(stopped_tasks.is_empty());

    let all_tasks = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list all");
    assert!(all_tasks.is_empty());
}

#[tokio::test]
async fn resolve_task_id_accepts_unique_short_prefix() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let id = Uuid::parse_str("956bc5ba-0f2c-4d3f-8a07-fd9f1f72b8c1").expect("uuid");
    let spec = build_remote_task_spec(
        id,
        Uuid::new_v4(),
        WorkloadPhase::Running,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    manager.persist_spec(&spec).await.expect("persist task");

    let resolved = manager
        .resolve_workload_id("956bc5ba")
        .await
        .expect("resolve prefix");

    assert_eq!(resolved, id);
}

#[tokio::test]
async fn resolve_task_id_accepts_compact_prefix_across_hyphen_boundary() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let id = Uuid::parse_str("956bc5ba-0f2c-4d3f-8a07-fd9f1f72b8c1").expect("uuid");
    let spec = build_remote_task_spec(
        id,
        Uuid::new_v4(),
        WorkloadPhase::Running,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    manager.persist_spec(&spec).await.expect("persist task");

    let resolved = manager
        .resolve_workload_id("956bc5ba0f2c")
        .await
        .expect("resolve prefix");

    assert_eq!(resolved, id);
}

#[tokio::test]
async fn resolve_task_id_rejects_ambiguous_prefix() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let a = Uuid::parse_str("956bc5ba-0f2c-4d3f-8a07-fd9f1f72b8c1").expect("uuid");
    let b = Uuid::parse_str("956bc5ba-11aa-4d3f-8a07-fd9f1f72b8c2").expect("uuid");
    let now = Utc::now().to_rfc3339();
    let first =
        build_remote_task_spec(a, Uuid::new_v4(), WorkloadPhase::Running, 1, 1, now.clone());
    let second = build_remote_task_spec(b, Uuid::new_v4(), WorkloadPhase::Running, 1, 1, now);
    manager.persist_spec(&first).await.expect("persist first");
    manager.persist_spec(&second).await.expect("persist second");

    let error = manager
        .resolve_workload_id("956bc5ba")
        .await
        .expect_err("ambiguous prefix should fail");

    assert!(error.to_string().contains("ambiguous"));
}

#[tokio::test]
async fn start_workload_fails_when_no_matching_slot() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    // Seed an initialized scheduler snapshot whose slot capacity cannot satisfy the request.
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(100, 32 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let result = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn start_tasks_batch_reserves_every_slot() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slots: Vec<_> = (1..=3)
        .map(|id| SlotSpec::new(id, SlotCapacity::new(200, 64 * 1_024 * 1_024)))
        .collect();
    scheduler.init_slots(slots).await.expect("init slots");

    let specs = manager
        .start_workloads_batch(vec![
            WorkloadStartRequest {
                name: "svc-a".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            },
            WorkloadStartRequest {
                name: "svc-b".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            },
        ])
        .await
        .expect("start batch");

    assert_eq!(specs.len(), 2);
    assert!(specs.iter().all(|spec| spec.slot_ids.len() == 1));

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 2);
}

#[tokio::test]
async fn start_tasks_batch_respects_existing_reservations() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(400, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec.clone()])
        .await
        .expect("init slots");

    let task_id = Uuid::new_v4();
    scheduler
        .reserve_slots(
            scheduler
                .snapshot()
                .await
                .unwrap()
                .expect("snapshot")
                .version,
            vec![SlotReservationRequest {
                slot_id: slot_spec.slot_id,
                owner: manager.local_node_id,
                task_id: Some(task_id),
                group_id: None,
            }],
        )
        .await
        .expect("reserve slot");

    let specs = manager
        .start_workloads_batch(vec![WorkloadStartRequest {
            name: "svc-a".into(),
            execution: empty_resolved_execution("img"),
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: crate::workload::model::IsolationMode::Standard,
            isolation_profile: None,
            gpu_device_ids: Vec::new(),
            id: Some(task_id),
            slot_ids: vec![slot_spec.slot_id],
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
        }])
        .await
        .expect("start with pre-reserved slot");

    assert_eq!(specs.len(), 1);
    assert_eq!(specs[0].slot_ids, vec![slot_spec.slot_id]);

    let created = mock_cm.created.lock().await.clone();
    assert_eq!(created.len(), 1);
}

#[tokio::test]
async fn start_workloads_gang_insufficient_capacity_admits_zero_workloads() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(100, 32 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let result = manager
        .start_workloads_gang(
            Uuid::new_v4(),
            vec![WorkloadStartRequest {
                name: "too-large".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            }],
        )
        .await;

    let err = result.expect_err("gang admission should fail when capacity is insufficient");
    let detail = format!("{err:#}");
    assert!(
        detail.contains("not enough schedulable slots or resources for gang reservation"),
        "gang capacity error should explain the reservation failure: {detail}"
    );
    assert!(
        detail.contains("1 workload"),
        "gang capacity error should include the workload count: {detail}"
    );
    assert!(
        mock_cm.created.lock().await.is_empty(),
        "failed gang admission must not create runtime instances"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list workloads")
            .is_empty(),
        "failed gang admission must not persist runnable workload rows"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "failed gang admission must not retain scheduler reservations"
    );
}

#[tokio::test]
async fn start_workloads_gang_runtime_failure_after_commit_cleans_local_reservation() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");
    mock_cm
        .create_errors
        .lock()
        .await
        .push_back(RuntimeError::OperationFailed("create failed".into()));

    let result = manager
        .start_workloads_gang(
            Uuid::new_v4(),
            vec![WorkloadStartRequest {
                name: "runtime-fails".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            }],
        )
        .await;

    assert!(result.is_err());
    let admission_records = manager
        .load_admission_group_records()
        .await
        .expect("load admission records after failed gang");
    assert!(
        admission_records
            .iter()
            .any(|record| record.phase == WorkloadAdmissionGroupPhase::AbortDecided),
        "runtime failure after commit should durably abort the admission group"
    );
    assert!(
        mock_cm.created.lock().await.is_empty(),
        "failed runtime create should not leave a created instance"
    );
    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "local cleanup should release the committed group reservation"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list workloads")
            .is_empty(),
        "local cleanup should remove failed group workload rows"
    );
}

#[tokio::test]
async fn rollback_committed_gang_group_releases_local_reservation_and_rows() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            manager.local_node_id,
            group_id,
            DEFAULT_PREPARED_LEASE_TTL_MS,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 64 * 1_024 * 1_024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect("prepare group lease");
    scheduler
        .commit_task_lease_group(group_id, manager.local_node_id, &prepared.leases)
        .await
        .expect("commit group lease");

    let mut spec = test_task_spec(&manager, "rollback-committed-gang");
    spec.id = task_id;
    spec.slot_ids = prepared.leases[0].slot_ids.clone();
    spec.slot_id = spec.slot_ids.first().copied();
    spec.admission_group_id = Some(group_id);
    spec.admission_state = WorkloadAdmissionState::GroupCommitted;
    manager.persist_spec(&spec).await.expect("persist task");

    manager
        .rollback_committed_gang_group(group_id, &HashMap::new(), &[], std::slice::from_ref(&spec))
        .await;

    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free)),
        "committed group rollback should release scheduler reservations"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list workloads")
            .is_empty(),
        "committed group rollback should remove workload rows"
    );
}

#[tokio::test]
async fn task_owned_locally_detects_remote_entries() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let local_spec = manager
        .start_workload("local", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start local task");

    assert!(
        manager
            .workload_owned_locally(local_spec.id)
            .await
            .expect("local ownership check")
    );

    let remote_id = Uuid::new_v4();
    let remote_value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: remote_id,
        name: "remote".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec![],
        tty: false,
        node_id: Uuid::new_v4(),
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });

    let store = manager.core.store.clone();
    store
        .upsert(&UuidKey::from(remote_id), remote_value.into())
        .await
        .expect("insert remote task value");

    assert!(
        !manager
            .workload_owned_locally(remote_id)
            .await
            .expect("remote ownership check")
    );
}

#[tokio::test]
async fn stream_local_task_logs_forwards_frames_and_options() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "loggable".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Failed,
        phase_reason: Some("crashed".to_string()),
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    let instance_name = format!("mantissa-{task_id}");
    mock_cm.log_frames.lock().await.insert(
        instance_name.clone(),
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdOut,
                message: b"hello stdout\n".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdErr,
                message: b"hello stderr\n".to_vec(),
            },
        ],
    );
    mock_cm.inspect.lock().await.insert(
        instance_name.clone(),
        RuntimeInfo {
            id: instance_name.clone(),
            name: instance_name.clone(),
            status: "Up".to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let options = RuntimeLogsOptions {
        follow: true,
        stdout: true,
        stderr: true,
        timestamps: true,
        tail: "25".to_string(),
    };
    let (logs_tx, mut logs_rx) = tokio::sync::mpsc::channel(8);
    manager
        .stream_local_workload_logs(task_id, &options, logs_tx)
        .await
        .expect("stream local logs");

    let mut frames = Vec::new();
    while let Some(frame) = logs_rx.recv().await {
        frames.push(frame);
    }

    let log_calls = mock_cm.log_calls.lock().await.clone();
    assert_eq!(log_calls, vec![(instance_name, options.clone())]);
    assert_eq!(
        frames,
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdOut,
                message: b"hello stdout\n".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdErr,
                message: b"hello stderr\n".to_vec(),
            },
        ]
    );
}

#[tokio::test]
async fn attach_local_task_forwards_input_output_and_options() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "attachable".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    let instance_name = format!("mantissa-{task_id}");
    mock_cm.attach_frames.lock().await.insert(
        instance_name.clone(),
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: b"ready\n".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdErr,
                message: b"warn\n".to_vec(),
            },
        ],
    );
    mock_cm.inspect.lock().await.insert(
        instance_name.clone(),
        RuntimeInfo {
            id: instance_name.clone(),
            name: instance_name.clone(),
            status: "Up".to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            config: RuntimeConfigInfo {
                tty: Some(false),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let options = RuntimeAttachOptions {
        logs: true,
        stream: true,
        stdin: true,
        stdout: true,
        stderr: true,
        detach_keys: Some("ctrl-p,ctrl-q".to_string()),
        tty: false,
        tty_width: None,
        tty_height: None,
    };
    let (output_tx, mut output_rx) = tokio::sync::mpsc::channel(8);
    let (input_tx, input_rx) = tokio::sync::mpsc::channel(8);
    input_tx
        .send(b"echo attached\n".to_vec())
        .await
        .expect("send attach input");
    drop(input_tx);

    manager
        .attach_local_workload(task_id, &options, output_tx, input_rx)
        .await
        .expect("attach local task");

    let mut frames = Vec::new();
    while let Some(frame) = output_rx.recv().await {
        frames.push(frame);
    }

    assert_eq!(
        mock_cm.attach_calls.lock().await.clone(),
        vec![(instance_name.clone(), options.clone())]
    );
    assert_eq!(
        mock_cm
            .attach_inputs
            .lock()
            .await
            .get(&instance_name)
            .cloned()
            .unwrap_or_default(),
        vec![b"echo attached\n".to_vec()]
    );
    assert_eq!(
        frames,
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: b"ready\n".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdErr,
                message: b"warn\n".to_vec(),
            },
        ]
    );
}

#[tokio::test]
async fn attach_local_task_uses_runtime_tty_when_persisted_spec_is_stale() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;
    let task_id = Uuid::new_v4();
    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "demo-task".to_string(),
        image: "demo:latest".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    let instance_name = format!("mantissa-{task_id}");
    mock_cm.inspect.lock().await.insert(
        instance_name.clone(),
        RuntimeInfo {
            id: instance_name.clone(),
            name: instance_name.clone(),
            status: "Up".to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            config: RuntimeConfigInfo {
                tty: Some(true),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let options = RuntimeAttachOptions {
        logs: false,
        stream: true,
        stdin: true,
        stdout: true,
        stderr: true,
        detach_keys: None,
        tty: false,
        tty_width: Some(80),
        tty_height: Some(24),
    };
    let (output_tx, _output_rx) = tokio::sync::mpsc::channel(1);
    let (input_tx, input_rx) = tokio::sync::mpsc::channel(1);
    drop(input_tx);

    manager
        .attach_local_workload(task_id, &options, output_tx, input_rx)
        .await
        .expect("attach local task");

    assert_eq!(
        mock_cm.attach_calls.lock().await.clone(),
        vec![(
            instance_name,
            RuntimeAttachOptions {
                tty: true,
                ..options
            }
        )]
    );
}

#[tokio::test]
async fn exec_local_task_forwards_input_output_and_options() {
    let (manager, _scheduler, mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let spec = WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "execable".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: manager.local_node_id,
        node_name: manager.local_node_name.clone(),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    };
    manager.persist_spec(&spec).await.expect("persist task");

    let instance_name = format!("mantissa-{task_id}");
    mock_cm.exec_stream_frames.lock().await.insert(
        instance_name.clone(),
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: b"/ # ".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdOut,
                message: b"done\n".to_vec(),
            },
        ],
    );
    mock_cm
        .exec_stream_results
        .lock()
        .await
        .push_back(Ok(RuntimeExecResult { exit_code: Some(0) }));
    mock_cm.inspect.lock().await.insert(
        instance_name.clone(),
        RuntimeInfo {
            id: instance_name.clone(),
            name: instance_name.clone(),
            status: "Up".to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            ..Default::default()
        },
    );

    let options = RuntimeExecOptions {
        interrupt_on_disconnect: false,
        command: vec!["sh".to_string(), "-c".to_string(), "echo done".to_string()],
        stdin: true,
        stdout: true,
        stderr: true,
        tty: true,
        detach_keys: Some("ctrl-p,ctrl-q".to_string()),
        tty_width: Some(80),
        tty_height: Some(24),
    };
    let (output_tx, mut output_rx) = tokio::sync::mpsc::channel(8);
    let (input_tx, input_rx) = tokio::sync::mpsc::channel(8);
    input_tx
        .send(RuntimeExecInput::Data(b"echo exec\n".to_vec()))
        .await
        .expect("send exec input");
    drop(input_tx);

    let result = manager
        .exec_local_workload(task_id, &options, output_tx, input_rx)
        .await
        .expect("exec local task");

    let mut frames = Vec::new();
    while let Some(frame) = output_rx.recv().await {
        frames.push(frame);
    }

    assert_eq!(result.exit_code, Some(0));
    assert_eq!(
        mock_cm.exec_stream_calls.lock().await.clone(),
        vec![(instance_name.clone(), options.clone())]
    );
    assert_eq!(
        mock_cm
            .exec_stream_inputs
            .lock()
            .await
            .get(&instance_name)
            .cloned()
            .unwrap_or_default(),
        vec![RuntimeExecInput::Data(b"echo exec\n".to_vec())]
    );
    assert_eq!(
        frames,
        vec![
            RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: b"/ # ".to_vec(),
            },
            RuntimeLogFrame {
                stream: RuntimeLogStream::StdOut,
                message: b"done\n".to_vec(),
            },
        ]
    );
}

#[tokio::test]
async fn start_tasks_batch_is_atomic_on_capacity_failure() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![
            SlotSpec::new(1, SlotCapacity::new(400, 128 * 1_024 * 1_024)),
            SlotSpec::new(2, SlotCapacity::new(400, 128 * 1_024 * 1_024)),
        ])
        .await
        .expect("init slots");

    manager
        .start_workload("baseline", "img", vec![], 400, 128 * 1_024 * 1_024, None)
        .await
        .expect("pre-existing container");

    let created_before = mock_cm.created.lock().await.len();

    let err = manager
        .start_workloads_batch(vec![
            WorkloadStartRequest {
                name: "svc-c".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            },
            WorkloadStartRequest {
                name: "svc-d".into(),
                execution: empty_resolved_execution("img"),
                execution_platform: ExecutionPlatform::Oci,
                isolation_mode: crate::workload::model::IsolationMode::Standard,
                isolation_profile: None,
                gpu_device_ids: Vec::new(),
                id: None,
                slot_ids: Vec::new(),
                owner: None,
                dependency_requirements: Vec::new(),
                service_placement_preferences: Vec::new(),
                target_node: None,
            },
        ])
        .await
        .expect_err("batch should fail when capacity is insufficient");

    assert!(
        err.chain()
            .any(|cause| cause.to_string().contains("scheduler reservation failed"))
    );

    let created_after = mock_cm.created.lock().await.len();
    assert_eq!(created_before, created_after);

    let snapshot = scheduler.snapshot().await.unwrap().expect("snapshot");
    let reserved = snapshot
        .slots
        .iter()
        .filter(|slot| matches!(slot.state, SlotState::Reserved(_)))
        .count();
    assert_eq!(reserved, 1);
}

#[tokio::test]
async fn runtime_attachments_created_and_removed_on_stop() {
    let (manager, scheduler, mock_cm, network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "test-net".to_string(),
        description: "test network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.42.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "with-net".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start batch with network");
    assert_eq!(specs.len(), 1);

    let task_spec = specs.remove(0);
    let attachments = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments");
    assert_eq!(attachments.len(), 1);
    let attachment = &attachments[0];
    assert_eq!(attachment.network_id, spec.id);
    assert_eq!(attachment.state, NetworkAttachmentState::Ready);
    assert_eq!(attachment.node_id, manager.local_node_id);
    assert!(attachment.assigned_ip.is_some());
    assert!(attachment.mac.is_some());

    assert_eq!(mock_cm.created.lock().await.len(), 1);

    let requested = manager
        .request_workload_stop(task_spec.id)
        .await
        .expect("request stop networked task");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile stop networked task");

    let attachments_after = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments after stop");
    assert!(attachments_after.is_empty());

    assert!(manager.inspect_workload(task_spec.id).await.is_err());
}

#[tokio::test]
async fn runtime_attachments_avoid_overlay_ip_collisions() {
    let (manager, scheduler, _mock_cm, network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![
            SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024)),
            SlotSpec::new(2, SlotCapacity::new(500, 128 * 1_024 * 1_024)),
        ])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "collision-net".to_string(),
        description: "collision test network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.92.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let first_id = Uuid::from_u128(1);
    let first_ip = allocate_overlay_address(&spec, first_id)
        .expect("allocate first task")
        .assigned_ip;
    let second_id = (2..10_000u128)
        .map(Uuid::from_u128)
        .find(|candidate| {
            allocate_overlay_address(&spec, *candidate)
                .expect("allocate candidate task")
                .assigned_ip
                == first_ip
        })
        .expect("find deterministic preferred-slot collision");

    let requests = [first_id, second_id]
        .into_iter()
        .map(|id| WorkloadStartRequest {
            name: format!("collision-{id}"),
            execution: ResolvedExecutionSpec {
                networks: vec![spec.id],
                ..empty_resolved_execution("img")
            },
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: crate::workload::model::IsolationMode::Standard,
            isolation_profile: None,
            gpu_device_ids: Vec::new(),
            id: Some(id),
            slot_ids: Vec::new(),
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
        })
        .collect::<Vec<_>>();

    manager
        .start_workloads_batch(requests)
        .await
        .expect("start colliding networked tasks");

    let attachments = network_registry
        .list_attachments(Some(spec.id))
        .expect("list collision attachments");
    assert_eq!(attachments.len(), 2);
    let assigned_ips = attachments
        .iter()
        .map(|attachment| {
            attachment
                .assigned_ip
                .clone()
                .expect("attachment should have assigned ip")
        })
        .collect::<std::collections::HashSet<_>>();
    assert_eq!(assigned_ips.len(), 2, "attachment IPs must be unique");
}

#[tokio::test]
async fn service_runtime_attachments_start_unpublished_until_controller_publishes() {
    let (manager, scheduler, _mock_cm, network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "service-net".to_string(),
        description: "service network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.52.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "service-backend".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        ))),
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start service task");
    let task_spec = specs.pop().expect("service task created");

    let attachments = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments");
    assert_eq!(attachments.len(), 1);
    assert!(
        !attachments[0].traffic_published,
        "service attachments should start unpublished until the service controller cuts traffic over"
    );

    manager
        .set_task_traffic_published(task_spec.id, true)
        .await
        .expect("publish task traffic");
    let published = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments after publish");
    assert!(published[0].traffic_published);
}

#[tokio::test]
async fn set_task_traffic_published_reports_missing_attachments() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();
    let value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "service-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now,
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network_id],
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), value.into())
        .await
        .expect("persist service task");

    let update = manager
        .set_task_traffic_published(task_id, true)
        .await
        .expect("set task traffic publication");
    assert_eq!(update, WorkloadTrafficPublicationUpdate::NoAttachments);
}

#[tokio::test]
async fn publish_task_traffic_when_ready_waits_for_ready_late_attachment() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "late-attachment-net".to_string(),
        description: "late attachment network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.54.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        network.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let task_id = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();
    let value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "service-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network.id],
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), value.into())
        .await
        .expect("persist service task");

    let manager_for_wait = manager.clone();
    let wait_publish = async move {
        manager_for_wait
            .publish_task_traffic_when_ready(task_id, std::time::Duration::from_secs(2))
            .await
    };
    let insert_attachment = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        let attachment_id =
            crate::network::types::compute_network_attachment_id(task_id, network.id);
        network_registry
            .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
                id: attachment_id,
                task_id,
                node_id: manager.local_node_id,
                instance_id: format!("mantissa-{task_id}"),
                network_id: network.id,
                task_updated_at: Some(now.clone()),
                requested_ip: Some("10.54.0.2".to_string()),
                assigned_ip: Some("10.54.0.2".to_string()),
                mac: Some("02:11:22:33:44:aa".to_string()),
                state: NetworkAttachmentState::Configuring,
                error: None,
                traffic_published: false,
                service_name: Some("svc".to_string()),
                template_name: Some("backend".to_string()),
            }))
            .await
            .expect("insert configuring attachment");

        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        network_registry
            .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
                id: attachment_id,
                task_id,
                node_id: manager.local_node_id,
                instance_id: format!("mantissa-{task_id}"),
                network_id: network.id,
                task_updated_at: Some(now),
                requested_ip: Some("10.54.0.2".to_string()),
                assigned_ip: Some("10.54.0.2".to_string()),
                mac: Some("02:11:22:33:44:aa".to_string()),
                state: NetworkAttachmentState::Ready,
                error: None,
                traffic_published: false,
                service_name: Some("svc".to_string()),
                template_name: Some("backend".to_string()),
            }))
            .await
            .expect("mark late attachment ready");
    };

    let (wait_result, _) = tokio::join!(wait_publish, insert_attachment);
    wait_result.expect("wait for late attachment publication");

    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list attachments after publish");
    assert_eq!(attachments.len(), 1);
    assert!(attachments[0].traffic_published);
}

#[tokio::test]
async fn ensure_task_service_traffic_ready_requires_local_network_readiness() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "service-traffic-ready-net".to_string(),
        description: "service traffic readiness network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.55.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");

    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Configuring,
            None,
        ))
        .await
        .expect("upsert configuring peer state");

    let task_id = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();
    let value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "service-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        command: Vec::new(),
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network.id],
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), value.into())
        .await
        .expect("persist service task");

    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network.id),
            task_id,
            node_id: manager.local_node_id,
            instance_id: format!("mantissa-{task_id}"),
            network_id: network.id,
            task_updated_at: Some(now),
            requested_ip: Some("10.55.0.2".to_string()),
            assigned_ip: Some("10.55.0.2".to_string()),
            mac: Some("02:11:22:33:44:ab".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: Some("svc".to_string()),
            template_name: Some("backend".to_string()),
        }))
        .await
        .expect("insert published attachment");

    let ready = manager
        .ensure_task_service_traffic_ready(task_id)
        .await
        .expect("evaluate service traffic readiness while network configuring");
    assert!(
        !ready,
        "service traffic must stay withdrawn until the local network peer is ready"
    );
    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list attachments while configuring");
    assert!(
        !attachments[0].traffic_published,
        "configuring networks must withdraw published service traffic"
    );

    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .expect("upsert ready peer state");

    let republished = manager
        .ensure_task_service_traffic_ready(task_id)
        .await
        .expect("republish service traffic after peer readiness");
    assert!(
        !republished,
        "the first successful publish pass should republish and ask callers to recheck"
    );
    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list attachments after republish");
    assert!(
        attachments[0].traffic_published,
        "ready local networks should republish service traffic"
    );

    let ready = manager
        .ensure_task_service_traffic_ready(task_id)
        .await
        .expect("re-evaluate service traffic readiness after republish");
    assert!(
        ready,
        "published ready attachments on a ready network should be routable"
    );
}

#[tokio::test]
async fn ensure_service_generation_traffic_ready_publishes_ready_networked_tasks() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "service-generation-ready-net".to_string(),
        description: "service generation traffic readiness network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.57.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .expect("upsert ready peer state");

    let task_id = Uuid::new_v4();
    let service = ServiceSpecValue::new(
        Uuid::new_v4(),
        "manifest",
        "svc-generation-ready",
        vec![networked_service_template("backend", network.id)],
        vec![task_id],
    );
    let now = Utc::now().to_rfc3339();
    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network.id),
            task_id,
            node_id: manager.local_node_id,
            instance_id: format!("mantissa-{task_id}"),
            network_id: network.id,
            task_updated_at: Some(now),
            requested_ip: Some("10.57.0.2".to_string()),
            assigned_ip: Some("10.57.0.2".to_string()),
            mac: Some("02:11:22:33:44:ad".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: false,
            service_name: Some(service.service_name.clone()),
            template_name: Some("backend".to_string()),
        }))
        .await
        .expect("insert unpublished ready attachment");

    let first_pass = manager
        .ensure_service_generation_traffic_ready(&service)
        .await
        .expect("publish service generation traffic");
    assert!(
        !first_pass,
        "first pass should publish rows and require one stable recheck"
    );
    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list attachments after generation publish");
    assert!(
        attachments[0].traffic_published,
        "ready generation attachment should be published"
    );

    let second_pass = manager
        .ensure_service_generation_traffic_ready(&service)
        .await
        .expect("recheck service generation traffic");
    assert!(
        second_pass,
        "already-published ready generation attachments should pass"
    );
}

#[tokio::test]
async fn ensure_service_generation_traffic_ready_withdraws_stale_peer_unready_publication() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "service-generation-withdraw-net".to_string(),
        description: "service generation withdrawal network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.58.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Configuring,
            None,
        ))
        .await
        .expect("upsert configuring peer state");

    let task_id = Uuid::new_v4();
    let service = ServiceSpecValue::new(
        Uuid::new_v4(),
        "manifest",
        "svc-generation-withdraw",
        vec![networked_service_template("backend", network.id)],
        vec![task_id],
    );
    let now = Utc::now().to_rfc3339();
    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network.id),
            task_id,
            node_id: manager.local_node_id,
            instance_id: format!("mantissa-{task_id}"),
            network_id: network.id,
            task_updated_at: Some(now),
            requested_ip: Some("10.58.0.2".to_string()),
            assigned_ip: Some("10.58.0.2".to_string()),
            mac: Some("02:11:22:33:44:ae".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: Some(service.service_name.clone()),
            template_name: Some("backend".to_string()),
        }))
        .await
        .expect("insert stale published attachment");

    let ready = manager
        .ensure_service_generation_traffic_ready(&service)
        .await
        .expect("withdraw stale service generation traffic");
    assert!(
        !ready,
        "generation readiness must wait while attachment peer state is not ready"
    );
    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list attachments after generation withdrawal");
    assert!(
        !attachments[0].traffic_published,
        "stale generation publication should be withdrawn"
    );
}

#[tokio::test]
async fn ensure_task_service_traffic_ready_uses_attachment_node_peer_readiness() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let network = NetworkSpecValue::new(NetworkSpecDraft {
        name: "remote-service-traffic-ready-net".to_string(),
        description: "remote service traffic readiness network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.56.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(network.clone())
        .await
        .expect("upsert network spec");

    let remote_node_id = Uuid::new_v4();
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            manager.local_node_id,
            "local-node",
            NetworkPeerState::Configuring,
            None,
        ))
        .await
        .expect("upsert configuring local peer state");
    network_registry
        .upsert_peer_state(NetworkPeerStateValue::new(
            network.id,
            remote_node_id,
            "remote-node",
            NetworkPeerState::Ready,
            None,
        ))
        .await
        .expect("upsert ready remote peer state");

    let task_id = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();
    let value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "remote-service-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        command: Vec::new(),
        tty: false,
        node_id: remote_node_id,
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network.id],
        cpu_millis: 100,
        memory_bytes: 64 * 1024 * 1024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), value.into())
        .await
        .expect("persist remote service task");

    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network.id),
            task_id,
            node_id: remote_node_id,
            instance_id: format!("mantissa-{task_id}"),
            network_id: network.id,
            task_updated_at: Some(now),
            requested_ip: Some("10.56.0.2".to_string()),
            assigned_ip: Some("10.56.0.2".to_string()),
            mac: Some("02:11:22:33:44:ac".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: false,
            service_name: Some("svc".to_string()),
            template_name: Some("backend".to_string()),
        }))
        .await
        .expect("insert remote ready attachment");

    let republished = manager
        .ensure_task_service_traffic_ready(task_id)
        .await
        .expect("publish remote service traffic using attachment node readiness");
    assert!(
        !republished,
        "the first successful pass should publish and ask callers to recheck"
    );
    let attachments = network_registry
        .list_attachments_for_task(task_id)
        .expect("list remote attachments after republish");
    assert!(
        attachments[0].traffic_published,
        "remote attachment should publish when its own network peer is ready"
    );

    let ready = manager
        .ensure_task_service_traffic_ready(task_id)
        .await
        .expect("re-evaluate remote service traffic readiness after republish");
    assert!(
        ready,
        "published remote attachment should be traffic-ready through its own peer state"
    );
}

#[tokio::test]
async fn withdraw_local_service_traffic_publication_only_touches_local_service_rows() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let local_network = Uuid::new_v4();
    let remote_network = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();

    let local_service_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, local_network),
        task_id,
        node_id: manager.local_node_id,
        instance_id: format!("mantissa-{task_id}"),
        network_id: local_network,
        task_updated_at: Some(now.clone()),
        requested_ip: Some("10.78.0.2".to_string()),
        assigned_ip: Some("10.78.0.2".to_string()),
        mac: Some("02:11:22:33:44:66".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });
    let remote_service_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, remote_network),
        task_id,
        node_id: remote_node,
        instance_id: format!("mantissa-{task_id}"),
        network_id: remote_network,
        task_updated_at: Some(now.clone()),
        requested_ip: Some("10.78.0.3".to_string()),
        assigned_ip: Some("10.78.0.3".to_string()),
        mac: Some("02:11:22:33:44:77".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });
    let local_non_service_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(Uuid::new_v4(), Uuid::new_v4()),
        task_id: Uuid::new_v4(),
        node_id: manager.local_node_id,
        instance_id: "mantissa-non-service".to_string(),
        network_id: Uuid::new_v4(),
        task_updated_at: Some(now),
        requested_ip: Some("10.78.0.4".to_string()),
        assigned_ip: Some("10.78.0.4".to_string()),
        mac: Some("02:11:22:33:44:88".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: None,
        template_name: None,
    });

    network_registry
        .upsert_attachment(local_service_attachment)
        .await
        .expect("insert local service attachment");
    network_registry
        .upsert_attachment(remote_service_attachment)
        .await
        .expect("insert remote service attachment");
    network_registry
        .upsert_attachment(local_non_service_attachment)
        .await
        .expect("insert local non-service attachment");

    let updated = manager
        .withdraw_local_service_traffic_publication()
        .await
        .expect("withdraw startup service traffic");
    assert_eq!(updated, 1);

    let attachments = network_registry
        .list_attachments(None)
        .expect("list attachments after startup withdrawal");
    let local_service = attachments
        .iter()
        .find(|attachment| attachment.network_id == local_network)
        .expect("local service attachment");
    assert!(
        !local_service.traffic_published,
        "local service rows must be withdrawn during startup recovery"
    );
    let remote_service = attachments
        .iter()
        .find(|attachment| attachment.network_id == remote_network)
        .expect("remote service attachment");
    assert!(
        remote_service.traffic_published,
        "remote rows must not be touched by local startup withdrawal"
    );
    let local_non_service = attachments
        .iter()
        .find(|attachment| attachment.instance_id == "mantissa-non-service")
        .expect("local non-service attachment");
    assert!(
        local_non_service.traffic_published,
        "non-service rows must not be withdrawn by the service startup path"
    );
}

#[tokio::test]
async fn stop_withdraws_attachment_traffic_before_runtime_stop() {
    let (manager, scheduler, mock_cm, network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "stop-net".to_string(),
        description: "stop network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.53.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "standalone-net".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start standalone task");
    let task_spec = specs.pop().expect("standalone task created");

    let attachments = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list initial attachments");
    assert_eq!(attachments.len(), 1);
    assert!(
        attachments[0].traffic_published,
        "standalone attachment should begin published"
    );

    *mock_cm.stop_delay.lock().await = Some(std::time::Duration::from_millis(300));

    let requested = manager
        .request_workload_stop(task_spec.id)
        .await
        .expect("request stop");
    let manager_for_stop = manager.clone();
    let inspect_during_stop = async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            let attachments = network_registry
                .list_attachments_for_task(task_spec.id)
                .expect("list attachments during stop");
            if attachments.len() == 1 && !attachments[0].traffic_published {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "attachment traffic should be withdrawn before runtime stop completes"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        assert!(
            mock_cm.stopped.lock().await.is_empty(),
            "runtime stop should still be pending while publication is already withdrawn"
        );
    };

    let stop_task = async move { manager_for_stop.reconcile_local_task(requested).await };
    let (_, stop_result) = tokio::join!(inspect_during_stop, stop_task);
    stop_result.expect("reconcile stop");
}

#[tokio::test]
async fn request_task_stop_cleans_up_after_teardown_failure() {
    let attachment: Arc<dyn AttachmentProvisionerApi> =
        Arc::new(FlakyAttachmentProvisioner::default());
    let (manager, scheduler, _mock_cm, network_registry) =
        setup_manager_with_forwarding(None, Some(attachment)).await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "flaky-net".to_string(),
        description: "flaky network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.99.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "flaky-task".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start batch with network");
    let task_spec = specs.remove(0);

    manager
        .request_workload_stop(task_spec.id)
        .await
        .expect("request stop flaky networked task");
    let stopping = manager
        .load_spec(task_spec.id)
        .await
        .expect("load stopping task");
    manager
        .reconcile_local_task(stopping)
        .await
        .expect("reconcile stop flaky networked task");

    let attachments_after = network_registry
        .list_attachments(Some(spec.id))
        .expect("list attachments after flaky stop");
    assert!(
        attachments_after.is_empty(),
        "expected attachments to be purged after teardown failure"
    );
}

#[tokio::test]
async fn remove_event_purges_remote_attachment_without_local_spec() {
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (manager, _scheduler, _mock_cm, network_registry) =
        setup_manager_with_forwarding(Some(event_tx), None).await;

    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, network_id),
        task_id,
        node_id: Uuid::new_v4(),
        instance_id: format!("mantissa-{task_id}"),
        network_id,
        task_updated_at: Some(Utc::now().to_rfc3339()),
        requested_ip: Some("10.77.0.2".to_string()),
        assigned_ip: Some("10.77.0.2".to_string()),
        mac: Some("02:11:22:33:44:55".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });

    network_registry
        .upsert_attachment(attachment)
        .await
        .expect("insert remote-owned attachment");
    assert_eq!(
        network_registry
            .list_attachments_for_task(task_id)
            .expect("list attachment before remove")
            .len(),
        1
    );

    manager
        .teardown_runtime_attachments(task_id, HashSet::new(), true)
        .await
        .expect("force teardown for removed task");

    assert!(
        network_registry
            .list_attachments_for_task(task_id)
            .expect("list attachment after remove")
            .is_empty(),
        "remove event should purge stale replicated attachment rows even without a local spec"
    );

    let event = tokio::time::timeout(std::time::Duration::from_secs(1), event_rx.recv())
        .await
        .expect("forwarding refresh event should not time out")
        .expect("forwarding refresh event should be emitted");
    match event {
        ForwardingEvent::TrafficPublicationChanged {
            network_id: observed,
        } => {
            assert_eq!(observed, network_id)
        }
        ForwardingEvent::AttachmentReady { network_id } => panic!(
            "attachment removal should emit publication refresh, not attachment-ready event: {network_id}"
        ),
    }
}

#[tokio::test]
async fn retiring_unavailable_service_workload_removes_remote_attachments() {
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (manager, _scheduler, _mock_cm, network_registry) =
        setup_manager_with_forwarding(Some(event_tx), None).await;

    let remote_node_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let mut spec = test_task_spec(&manager, "remote-service-task");
    spec.state = WorkloadPhase::Running;
    spec.node_id = remote_node_id;
    spec.node_name = "remote-node".to_string();
    spec.owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
        "svc", "backend", 1,
    )));
    manager
        .persist_spec(&spec)
        .await
        .expect("persist remote task");

    let attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(spec.id, network_id),
        task_id: spec.id,
        node_id: remote_node_id,
        instance_id: format!("mantissa-{}", spec.id),
        network_id,
        task_updated_at: Some(spec.updated_at.clone()),
        requested_ip: Some("10.77.0.2".to_string()),
        assigned_ip: Some("10.77.0.2".to_string()),
        mac: Some("02:11:22:33:44:55".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });
    network_registry
        .upsert_attachment(attachment)
        .await
        .expect("insert remote-owned attachment");

    let retired = manager
        .retire_unavailable_service_workload(
            spec.id,
            manager.core.registry.cluster_view().active_view(),
            "owner left",
        )
        .await
        .expect("retire unavailable service workload");

    assert_eq!(retired.state, WorkloadPhase::Stopped);
    assert!(
        network_registry
            .list_attachments_for_task(spec.id)
            .expect("list attachments after retirement")
            .is_empty(),
        "retiring an unavailable service task should purge its network attachments"
    );

    let event = tokio::time::timeout(std::time::Duration::from_secs(1), event_rx.recv())
        .await
        .expect("forwarding refresh event should not time out")
        .expect("forwarding refresh event should be emitted");
    match event {
        ForwardingEvent::TrafficPublicationChanged {
            network_id: observed,
        } => {
            assert_eq!(observed, network_id)
        }
        ForwardingEvent::AttachmentReady { network_id } => panic!(
            "attachment retirement should emit publication refresh, not attachment-ready event: {network_id}"
        ),
    }
}

/// Keeps service cleanup tests on temporary stores and the mock runtime without starting a node.
struct RetiredServiceAttachmentFixture {
    manager: WorkloadManager,
    controller: crate::services::ServiceController,
    attachment_store: crate::store::replicated::networks::NetworkAttachmentStore,
    task: WorkloadSpec,
    service: ServiceSpecValue,
    attachment: NetworkAttachmentValue,
    forwarding_events: mpsc::UnboundedReceiver<ForwardingEvent>,
    _directory: tempfile::TempDir,
}

impl RetiredServiceAttachmentFixture {
    /// Lets attachment tests retry cleanup immediately after replaying a saved attachment.
    async fn new(state: WorkloadPhase) -> Self {
        Self::with_cleanup_min_age(state, ChronoDuration::zero()).await
    }

    /// Shares the workload manager's dependencies with an unstarted service controller.
    async fn with_cleanup_min_age(state: WorkloadPhase, cleanup_min_age: ChronoDuration) -> Self {
        use crate::network::controller::{NetworkController, NetworkControllerInit};
        use crate::services::ServiceReconcileTrigger;
        use crate::services::{
            ServiceController, ServiceControllerConfig, ServiceControllerTiming,
        };
        use crate::workload::network_prerequisites::WorkloadNetworkPrerequisites;

        let (event_tx, forwarding_events) = mpsc::unbounded_channel();
        let (mut manager, _, _, _) = setup_manager_with_forwarding(Some(event_tx), None).await;
        let (database, directory) = temp_db("retired-service-attachments");
        let node_id = manager.local_node_id;
        let attachment_store = open_network_attachment_store(database.clone(), node_id).unwrap();
        let network_registry = NetworkRegistry::new(
            open_network_spec_store(database.clone(), node_id).unwrap(),
            open_network_peer_store(database.clone(), node_id).unwrap(),
            attachment_store.clone(),
            open_network_address_store(database.clone(), node_id).expect("open address claims"),
            database.clone(),
        )
        .expect("restore local network state");
        manager.networking.network_registry = network_registry.clone();
        let ingress_pools = crate::ingress::registry::IngressPoolRegistry::new(
            crate::store::replicated::ingress::open_ingress_pool_store(database, node_id).unwrap(),
        );
        let network_controller = NetworkController::new(NetworkControllerInit {
            registry: network_registry.clone(),
            cluster_registry: manager.core.registry.clone(),
            ingress_pools,
            workload_store: manager.core.store.clone(),
            service_registry: manager.core.service_registry.clone(),
            node_id,
            node_name: manager.local_node_name.clone(),
            gossip_tx: manager.core.tx.clone(),
            forwarding_events: None,
            attachment_sync_notify: None,
            network_demand_sync_notify: None,
            reconcile_drift_interval: None,
            attachment_refresh_interval: None,
        })
        .unwrap();
        let controller = ServiceController::new(ServiceControllerConfig {
            registry: manager.core.service_registry.clone(),
            workload_manager: manager.clone(),
            cluster_registry: manager.core.registry.clone(),
            network_registry: network_registry.clone(),
            network_controller: None,
            network_prerequisites: WorkloadNetworkPrerequisites::new(
                network_registry,
                network_controller,
                manager.core.registry.clone(),
                manager.core.tx.clone(),
            ),
            volume_registry: manager.volumes.volume_registry.clone(),
            gossip_tx: manager.core.tx.clone(),
            gossip_rx: manager.core.rx.clone(),
            local_node_id: node_id,
            health_monitor: manager.core.registry.health_monitor(),
            reconcile_trigger: ServiceReconcileTrigger::new(),
            timing: ServiceControllerTiming::production().with_cleanup_min_age(cleanup_min_age),
        });

        let network_id = Uuid::new_v4();
        let mut task = test_task_spec(&manager, "retired-service-task");
        task.state = state;
        task.node_id = Uuid::new_v4();
        task.networks = vec![network_id];
        task.owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "svc", "backend", 1,
        )));
        manager.persist_spec(&task).await.unwrap();
        let service = ServiceSpecValue::new(
            Uuid::new_v4(),
            "svc",
            "svc",
            vec![networked_service_template("backend", network_id)],
            vec![Uuid::new_v4()],
        );
        let attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task.id, network_id),
            task_id: task.id,
            node_id: task.node_id,
            instance_id: "retired-instance".to_string(),
            network_id,
            task_updated_at: Some(task.updated_at.clone()),
            requested_ip: None,
            assigned_ip: Some("10.77.0.2".to_string()),
            mac: Some("02:11:22:33:44:55".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: Some("svc".to_string()),
            template_name: Some("backend".to_string()),
        });
        manager
            .networking
            .network_registry
            .upsert_attachment(attachment)
            .await
            .unwrap();
        let attachment = manager
            .networking
            .network_registry
            .list_attachments_for_task(task.id)
            .unwrap()
            .remove(0);

        Self {
            manager,
            controller,
            attachment_store,
            task,
            service,
            attachment,
            forwarding_events,
            _directory: directory,
        }
    }

    /// Runs one ordinary cleanup pass while the original runtime owner remains down.
    async fn reconcile(&self) {
        self.controller
            .reconcile_extra_tasks_from_store(
                &self.service,
                &[self.manager.local_node_id],
                &HashMap::from([(self.task.node_id, mantissa_health::Status::Down)]),
            )
            .await
            .unwrap();
    }

    /// Checks that attachment withdrawal wakes discovery and remote forwarding reconciliation.
    fn expect_forwarding_refresh(&mut self) {
        assert!(matches!(
            self.forwarding_events.try_recv().unwrap(),
            ForwardingEvent::TrafficPublicationChanged { network_id } if network_id == self.attachment.network_id
        ));
    }
}

/// An assigned replacement lets survivors finish stopping the old task on a down node.
#[tokio::test]
async fn superseded_service_task_on_down_node_retires_before_cleanup_grace() {
    use mantissa_health::Status as HealthStatus;

    for state in [WorkloadPhase::Running, WorkloadPhase::Stopping] {
        let cleanup_min_age =
            crate::services::ServiceControllerTiming::production().cleanup_min_age;
        let mut fixture =
            RetiredServiceAttachmentFixture::with_cleanup_min_age(state.clone(), cleanup_min_age)
                .await;
        let failed_node = fixture.task.node_id;
        let survivor = fixture.manager.local_node_id;
        let mut replacement = fixture.task.clone();
        replacement.id = Uuid::new_v4();
        replacement.node_id = survivor;
        replacement.state = WorkloadPhase::Running;
        replacement.owner = Some(WorkloadOwner::ServiceReplica(
            WorkloadServiceMetadata::new("svc", "backend", 1).with_handoff(fixture.task.id),
        ));
        fixture.manager.persist_spec(&replacement).await.unwrap();

        // A visible handoff can arrive ahead of the service assignment. Keep the young
        // task during that gap, even when its owner is known to be down.
        fixture.reconcile().await;
        let old_task = fixture
            .manager
            .inspect_workload(fixture.task.id)
            .await
            .unwrap();
        assert_eq!(old_task.state, state, "the handoff is not assigned yet");

        // Once assigned, the replacement still cannot authorize retirement while the old
        // node is only suspected to be down.
        fixture.service.set_replica_ids(vec![replacement.id]);
        let health = HashMap::from([(failed_node, HealthStatus::Suspect)]);
        fixture
            .controller
            .reconcile_extra_tasks_from_store(&fixture.service, &[survivor], &health)
            .await
            .unwrap();
        let old_task = fixture
            .manager
            .inspect_workload(fixture.task.id)
            .await
            .unwrap();
        assert_eq!(
            old_task.state, state,
            "the task owner is only suspected down"
        );

        // The original node can no longer finish stopping the task. There are no
        // attachments to retry, so cleanup has to update the saved task state itself.
        fixture
            .manager
            .networking
            .network_registry
            .remove_attachment(fixture.attachment.id)
            .await
            .unwrap();
        fixture.reconcile().await;

        let retired = fixture
            .manager
            .inspect_workload(fixture.task.id)
            .await
            .unwrap();
        assert_eq!(
            retired.state,
            WorkloadPhase::Stopped,
            "old task was {state:?}"
        );
        assert_eq!(retired.phase_version, old_task.phase_version + 1);
        assert_eq!(
            fixture
                .manager
                .inspect_workload(replacement.id)
                .await
                .unwrap()
                .state,
            WorkloadPhase::Running,
            "the assigned replacement must stay running"
        );
    }
}

/// Replayed attachment deltas must be removed again after workload retirement has converged.
#[tokio::test]
async fn retired_service_attachment_replayed_by_sync_is_cleaned_again() {
    let mut fixture = RetiredServiceAttachmentFixture::new(WorkloadPhase::Running).await;
    let key = UuidKey::from(fixture.attachment.id);
    let delayed = fixture.attachment_store.get_reg(&key).unwrap().unwrap();
    let mut replacement = fixture.task.clone();
    replacement.id = fixture.service.replica_ids[0];
    replacement.node_id = fixture.manager.local_node_id;
    fixture.manager.persist_spec(&replacement).await.unwrap();
    let mut current_attachment = fixture.attachment.clone();
    current_attachment.id = crate::network::types::compute_network_attachment_id(
        replacement.id,
        current_attachment.network_id,
    );
    current_attachment.task_id = replacement.id;
    current_attachment.node_id = replacement.node_id;
    current_attachment.instance_id = "replacement-instance".to_string();
    current_attachment.assigned_ip = Some("10.77.0.3".to_string());
    current_attachment.mac = Some("02:22:33:44:55:66".to_string());
    fixture
        .manager
        .networking
        .network_registry
        .upsert_attachment(current_attachment.clone())
        .await
        .unwrap();
    let current_attachment = fixture
        .manager
        .networking
        .network_registry
        .list_attachments_for_task(replacement.id)
        .unwrap()
        .remove(0);

    fixture.reconcile().await;
    fixture.expect_forwarding_refresh();
    let retired = fixture
        .manager
        .inspect_workload(fixture.task.id)
        .await
        .unwrap();
    assert_eq!(retired.state, WorkloadPhase::Stopped);
    let workload_clock = fixture.manager.core.store.change_clock();

    for _ in 0..3 {
        fixture
            .attachment_store
            .apply_delta_chunk_update_mst(vec![(key, delayed.clone())], Vec::new())
            .await
            .unwrap();
        assert_eq!(
            fixture
                .manager
                .networking
                .network_registry
                .list_attachments(None)
                .unwrap()
                .len(),
            2
        );

        fixture.reconcile().await;

        assert_eq!(
            fixture
                .manager
                .networking
                .network_registry
                .list_attachments(None)
                .unwrap(),
            vec![current_attachment.clone()]
        );
        assert_eq!(fixture.manager.core.store.change_clock(), workload_clock);
        fixture.expect_forwarding_refresh();
    }

    fixture.reconcile().await;
    assert!(fixture.forwarding_events.try_recv().is_err());
}

/// Attachment retries preserve saved task state when there is no confirmed replacement.
#[tokio::test]
async fn retired_service_attachment_cleanup_preserves_workload_state_without_replacement() {
    for state in [
        WorkloadPhase::Stopping,
        WorkloadPhase::Stopped,
        WorkloadPhase::Failed,
        WorkloadPhase::Exited(0),
    ] {
        let mut fixture = RetiredServiceAttachmentFixture::new(state.clone()).await;
        fixture.task.owner = Some(WorkloadOwner::ServiceReplica(
            WorkloadServiceMetadata::new("svc", "backend", 1).with_handoff(Uuid::new_v4()),
        ));
        fixture.manager.persist_spec(&fixture.task).await.unwrap();
        let workload_clock = fixture.manager.core.store.change_clock();

        fixture.reconcile().await;

        assert!(
            fixture
                .manager
                .networking
                .network_registry
                .list_attachments(None)
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            fixture
                .manager
                .inspect_workload(fixture.task.id)
                .await
                .unwrap()
                .state,
            state
        );
        assert_eq!(fixture.manager.core.store.change_clock(), workload_clock);
        fixture.expect_forwarding_refresh();
    }
}

/// Delayed service state and uncertain peer health must keep legitimate attachments intact.
#[tokio::test]
async fn retired_service_attachment_cleanup_respects_assignment_and_ownership() {
    for case in [
        "desired",
        "alive",
        "suspect",
        "unknown",
        "future-generation",
        "other-cleanup-owner",
        "local-owner",
    ] {
        let mut fixture = RetiredServiceAttachmentFixture::new(WorkloadPhase::Stopped).await;
        let mut eligible_nodes = vec![fixture.manager.local_node_id];
        let mut health = HashMap::from([(fixture.task.node_id, mantissa_health::Status::Down)]);
        match case {
            "desired" => fixture.service.set_replica_ids(vec![fixture.task.id]),
            "alive" => {
                health.insert(fixture.task.node_id, mantissa_health::Status::Alive);
            }
            "suspect" => {
                health.insert(fixture.task.node_id, mantissa_health::Status::Suspect);
            }
            "unknown" => health.clear(),
            "future-generation" => {
                fixture.task.owner = Some(WorkloadOwner::ServiceReplica(
                    WorkloadServiceMetadata::new("svc", "backend", 1).with_service_epoch(1),
                ));
                fixture.manager.persist_spec(&fixture.task).await.unwrap();
            }
            "other-cleanup-owner" => eligible_nodes = vec![Uuid::new_v4()],
            "local-owner" => {
                fixture.task.node_id = fixture.manager.local_node_id;
                fixture.manager.persist_spec(&fixture.task).await.unwrap();
            }
            _ => unreachable!(),
        }
        let workload_clock = fixture.manager.core.store.change_clock();

        fixture
            .controller
            .reconcile_extra_tasks_from_store(&fixture.service, &eligible_nodes, &health)
            .await
            .unwrap();

        assert_eq!(
            fixture
                .manager
                .networking
                .network_registry
                .list_attachments(None)
                .unwrap(),
            vec![fixture.attachment.clone()],
            "{case}"
        );
        assert_eq!(
            fixture.manager.core.store.change_clock(),
            workload_clock,
            "{case}"
        );
    }
}

/// A valid attachment for a current task must still propagate after its earlier row was removed.
#[tokio::test]
async fn retired_service_attachment_cleanup_allows_current_task_reattachment() {
    use mantissa_store::adapter::RegAdapter;

    let mut fixture = RetiredServiceAttachmentFixture::new(WorkloadPhase::Running).await;
    fixture.service.set_replica_ids(vec![fixture.task.id]);
    fixture
        .attachment_store
        .remove(&UuidKey::from(fixture.attachment.id))
        .await
        .unwrap();
    let mut recreated = fixture.attachment.clone();
    recreated.instance_id = "new-runtime-instance".to_string();
    let register = crate::store::replicated::networks::NetworkAttachmentRegAdapter::upsert_reg(
        None,
        &fixture.task.node_id,
        recreated.clone(),
    );

    fixture
        .attachment_store
        .apply_delta_chunk_update_mst(vec![(UuidKey::from(recreated.id), register)], Vec::new())
        .await
        .unwrap();
    fixture.reconcile().await;

    assert_eq!(
        fixture
            .manager
            .networking
            .network_registry
            .list_attachments(None)
            .unwrap(),
        vec![recreated]
    );
    assert_eq!(
        fixture
            .manager
            .inspect_workload(fixture.task.id)
            .await
            .unwrap()
            .state,
        WorkloadPhase::Running
    );
}

#[tokio::test]
async fn teardown_published_local_attachment_emits_publication_refresh() {
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (manager, _scheduler, _mock_cm, network_registry) =
        setup_manager_with_forwarding(Some(event_tx), None).await;

    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, network_id),
        task_id,
        node_id: manager.local_node_id,
        instance_id: format!("mantissa-{task_id}"),
        network_id,
        task_updated_at: Some(Utc::now().to_rfc3339()),
        requested_ip: Some("10.77.0.2".to_string()),
        assigned_ip: Some("10.77.0.2".to_string()),
        mac: Some("02:11:22:33:44:55".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });

    network_registry
        .upsert_attachment(attachment)
        .await
        .expect("insert local published attachment");

    manager
        .teardown_runtime_attachments(task_id, HashSet::new(), true)
        .await
        .expect("force teardown for published task");

    let event = event_rx
        .recv()
        .await
        .expect("publication refresh event should be emitted");
    match event {
        ForwardingEvent::TrafficPublicationChanged {
            network_id: observed,
        } => {
            assert_eq!(observed, network_id)
        }
        ForwardingEvent::AttachmentReady { network_id } => panic!(
            "attachment removal should emit publication refresh, not attachment-ready event: {network_id}"
        ),
    }
}

#[tokio::test]
async fn duplicate_remove_event_does_not_poison_future_epoch_upsert() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");
    manager
        .handle_event(WorkloadEvent::Remove {
            id: original.id,
            task_epoch: original.task_epoch,
        })
        .await
        .expect("apply duplicate remove event");

    let mut replacement = original.clone();
    replacement.node_id = Uuid::new_v4();
    replacement.node_name = "remote-node".to_string();
    replacement.state = WorkloadPhase::Running;
    replacement.updated_at = (Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
    replacement.task_epoch = replacement.task_epoch.saturating_add(1);
    replacement.phase_version = replacement.phase_version.saturating_add(1);

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(replacement.clone())))
        .await
        .expect("apply replacement upsert");

    let tasks = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list tasks after replacement");
    assert_eq!(
        tasks.len(),
        1,
        "replacement should be accepted after duplicate remove"
    );
    assert_eq!(tasks[0].id, replacement.id);
    assert_eq!(tasks[0].task_epoch, replacement.task_epoch);
}

#[tokio::test]
async fn repeated_remove_spec_does_not_move_removed_task_root() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");
    let root_after_remove = manager
        .core
        .store
        .root_digest()
        .await
        .expect("read current store root");
    let clock_after_remove = manager.core.store.change_clock();

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("repeat task spec remove");

    assert_eq!(
        manager
            .core
            .store
            .root_digest()
            .await
            .expect("read current store root"),
        root_after_remove
    );
    assert_eq!(manager.core.store.change_clock(), clock_after_remove);
}

#[tokio::test]
async fn next_epoch_after_remove_uses_durable_removal() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let started = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    manager
        .remove_spec_through_epoch(started.id, started.task_epoch)
        .await
        .expect("remove task spec");

    let next = manager
        .next_task_epoch_for_assignment(started.id, manager.local_node_id, &[1])
        .await
        .expect("next epoch");
    assert_eq!(
        next,
        started.task_epoch.saturating_add(1),
        "removed task should restart on a newer epoch"
    );
}

#[tokio::test]
async fn next_epoch_after_conflicting_concurrent_assignment_uses_snapshot_max() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let mut local = test_task_spec(&manager, "svc");
    local.id = task_id;
    local.state = WorkloadPhase::Running;
    local.slot_ids = vec![11];
    local.slot_id = Some(11);
    local.task_epoch = 7;
    local.phase_version = 1;
    local.updated_at = (Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
    manager
        .persist_spec(&local)
        .await
        .expect("persist local task");

    let mut remote = build_remote_task_spec(
        task_id,
        Uuid::nil(),
        WorkloadPhase::Running,
        7,
        1,
        Utc::now().to_rfc3339(),
    );
    remote.slot_ids = vec![22];
    remote.slot_id = Some(22);

    let (remote_db, _remote_dir) = temp_db("tasks-concurrent-epoch");
    let remote_store =
        open_workload_store(remote_db, Uuid::new_v4()).expect("open remote workload store");
    remote_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild remote workload store");
    remote_store
        .upsert(&UuidKey::from(task_id), spec_to_value(&remote).into())
        .await
        .expect("persist remote concurrent task");

    let remote_ranges = remote_store
        .page_range_summary()
        .await
        .expect("remote page ranges");
    let (regs, tombs) = remote_store
        .export_page_ranges_delta(&remote_ranges)
        .expect("export remote delta");
    manager
        .core
        .store
        .apply_delta_chunk_update_mst(regs, tombs)
        .await
        .expect("apply remote concurrent delta");

    let snapshot = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(task_id))
        .expect("load concurrent snapshot")
        .expect("task snapshot should exist");
    assert!(
        snapshot.as_slice().len() >= 2,
        "split-style concurrent assignments should retain both values before cutover"
    );

    let next = manager
        .next_task_epoch_for_assignment(task_id, manager.local_node_id, &[11])
        .await
        .expect("next epoch");
    assert_eq!(
        next, 8,
        "conflicting concurrent assignments should force a fresh cutover epoch"
    );
}

#[tokio::test]
async fn stale_remove_event_does_not_delete_active_local_task() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut running = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    running.task_epoch = 1;
    manager
        .persist_spec(&running)
        .await
        .expect("advance active task epoch");

    manager
        .handle_event(WorkloadEvent::Remove {
            id: running.id,
            task_epoch: 0,
        })
        .await
        .expect("handle stale remove");

    let persisted = manager
        .load_spec(running.id)
        .await
        .expect("running task should remain persisted");
    assert_eq!(persisted.id, running.id);
    assert_eq!(persisted.node_id, manager.local_node_id);
    assert_eq!(persisted.state, WorkloadPhase::Running);
}

#[tokio::test]
async fn stale_upsert_after_durable_remove_is_ignored_until_newer_epoch() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");

    original.node_id = Uuid::new_v4();
    original.node_name = "remote-node".to_string();
    original.state = WorkloadPhase::Stopping;

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(original.clone())))
        .await
        .expect("stale upsert should be handled");
    let after_stale = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list after stale upsert");
    assert!(
        after_stale.is_empty(),
        "stale upsert should not recreate removed task rows"
    );

    let mut fresh = original.clone();
    fresh.state = WorkloadPhase::Running;
    fresh.updated_at = (Utc::now() + chrono::Duration::seconds(1)).to_rfc3339();
    fresh.task_epoch = fresh.task_epoch.saturating_add(1);

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(fresh.clone())))
        .await
        .expect("fresh upsert should be accepted");
    let after_fresh = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list after fresh upsert");
    assert_eq!(
        after_fresh.len(),
        1,
        "newer-epoch upsert should recreate the row"
    );
    assert_eq!(after_fresh[0].id, fresh.id);
}

#[tokio::test]
async fn durable_removal_rejects_stale_upsert_without_memory_cache() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");

    original.node_id = Uuid::new_v4();
    original.node_name = "remote-node".to_string();
    original.state = WorkloadPhase::Stopping;

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(original.clone())))
        .await
        .expect("upsert should be handled");
    let after_stale = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list after upsert");
    assert!(
        after_stale.is_empty(),
        "the durable removal must reject the stale epoch without an in-memory cache"
    );

    original.task_epoch = original.task_epoch.saturating_add(1);
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(original.clone())))
        .await
        .expect("new task epoch should be handled");
    let after_new_epoch = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list after new task epoch");
    assert_eq!(after_new_epoch.len(), 1);
    assert_eq!(after_new_epoch[0].id, original.id);
    assert_eq!(after_new_epoch[0].task_epoch, original.task_epoch);
}

#[tokio::test]
async fn durable_removal_rejects_a_late_local_write_from_the_same_epoch() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");

    original.state = WorkloadPhase::Stopping;
    let error = manager
        .persist_spec(&original)
        .await
        .expect_err("same-epoch local state must not replace a durable removal");
    assert!(
        error.to_string().contains("was removed through epoch"),
        "late local write should report the durable removal: {error:#}"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list after rejected local write")
            .is_empty(),
        "the rejected local write must not recreate the task"
    );
}

#[tokio::test]
async fn durable_removal_rejects_the_whole_late_local_batch() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let mut removed = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");
    manager
        .remove_spec_through_epoch(removed.id, removed.task_epoch)
        .await
        .expect("remove task spec");
    removed.state = WorkloadPhase::Stopping;
    let fresh = test_task_spec(&manager, "fresh-batch-task");

    let error = manager
        .persist_specs_batch(&[fresh.clone(), removed])
        .await
        .expect_err("a stale task should reject its whole batch");
    assert!(
        error.to_string().contains("was removed through epoch"),
        "rejected batch should report the durable removal: {error:#}"
    );
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list after rejected batch")
            .is_empty(),
        "a rejected batch must not persist its other task"
    );
    assert!(
        manager
            .core
            .store
            .get_snapshot(&UuidKey::from(fresh.id))
            .expect("read fresh task row")
            .is_none(),
        "the unrelated task in the rejected batch must not be written"
    );
}

#[tokio::test]
async fn stale_delta_after_durable_remove_does_not_recreate_row() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let slot_spec = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    scheduler
        .init_slots(vec![slot_spec])
        .await
        .expect("init slots");

    let original = manager
        .start_workload("svc", "img", vec![], 200, 64 * 1_024 * 1_024, None)
        .await
        .expect("start container");

    manager
        .remove_spec_through_epoch(original.id, original.task_epoch)
        .await
        .expect("remove task spec");

    let remote_node = Uuid::new_v4();
    let stale_delta = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: original.id,
        name: original.name.clone(),
        image: original.image.clone(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Stopping,
        phase_reason: None,
        phase_progress: None,
        created_at: original.created_at.clone(),
        updated_at: (Utc::now() + chrono::Duration::seconds(30)).to_rfc3339(),
        command: original.command.clone(),
        tty: false,
        node_id: remote_node,
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: original.task_epoch,
        phase_version: original.phase_version,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });

    let (remote_db, _remote_dir) = temp_db("tasks-sync-tomb");
    let remote_store =
        open_workload_store(remote_db, Uuid::new_v4()).expect("open remote workload store");
    remote_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild remote workload store");
    remote_store
        .upsert(&UuidKey::from(original.id), stale_delta.into())
        .await
        .expect("write stale value to remote store");

    let remote_ranges = remote_store
        .page_range_summary()
        .await
        .expect("remote page ranges");
    let (regs, tombs) = remote_store
        .export_page_ranges_delta(&remote_ranges)
        .expect("export remote delta");
    let stale_registers = regs.clone();
    manager
        .core
        .store
        .apply_delta_chunk_update_mst(regs, tombs)
        .await
        .expect("apply stale delta to local store");

    let after_stale = manager
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list after stale delta");
    assert!(
        after_stale.is_empty(),
        "durable removal should block stale delta replay for removed task rows"
    );

    let report = manager
        .core
        .store
        .compact_registers(&StoreGcPolicy {
            tombstone_min_retention_ms: 0,
            tombstone_batch_limit: 0,
            mvreg_batch_limit: 16,
            mvreg_max_values: Some(1),
        })
        .await
        .expect("compact concurrent task state and removal");
    assert_eq!(report.registers_compacted, 1);
    manager
        .core
        .store
        .apply_delta_chunk_update_mst(stale_registers, Vec::new())
        .await
        .expect("replay stale task state after compaction");
    assert!(
        manager
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list after stale post-compaction replay")
            .is_empty(),
        "compaction must keep enough CRDT history to reject stale task state"
    );

    let local_ranges = manager
        .core
        .store
        .page_range_summary()
        .await
        .expect("local page ranges after conflict");
    let (regs, tombs) = manager
        .core
        .store
        .export_page_ranges_delta(&local_ranges)
        .expect("export resolved local delta");
    remote_store
        .apply_delta_chunk_update_mst(regs, tombs)
        .await
        .expect("apply resolved delta to remote store");
    assert_eq!(
        manager
            .core
            .store
            .root_digest()
            .await
            .expect("read current store root"),
        remote_store
            .root_digest()
            .await
            .expect("read current store root"),
        "both stores must converge after receiving task state and removal in opposite orders"
    );
    let remote_snapshot = remote_store
        .get_snapshot(&UuidKey::from(original.id))
        .expect("read converged remote row")
        .expect("converged row should retain the durable removal");
    assert!(
        select_best_workload_value(remote_snapshot.as_slice()).is_none(),
        "the converged row must remain removed"
    );
}

/// Builds a remote-owned task specification for ordering and sync/gossip conflict tests.
fn build_remote_task_spec(
    id: Uuid,
    node_id: Uuid,
    state: WorkloadPhase,
    task_epoch: u64,
    phase_version: u64,
    updated_at: String,
) -> WorkloadSpec {
    WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: "remote-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state,
        phase_reason: None,
        phase_progress: None,
        created_at: updated_at.clone(),
        updated_at,
        command: Vec::new(),
        tty: false,
        node_id,
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        slot_id: Some(1),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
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
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch,
        phase_version,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    }
}

/// Builds a compact remote-owned task status payload for lifecycle gossip tests.
fn build_remote_task_status(spec: &WorkloadSpec) -> WorkloadStatus {
    WorkloadStatus::from_spec(spec)
}

#[tokio::test]
async fn out_of_order_task_upsert_keeps_newer_running_state() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let running = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Running,
        3,
        9,
        now.to_rfc3339(),
    );
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(running.clone())))
        .await
        .expect("apply running upsert");

    let delayed_pending = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Pending,
        running.task_epoch,
        running.phase_version.saturating_sub(1),
        (now + chrono::Duration::seconds(60)).to_rfc3339(),
    );
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(delayed_pending)))
        .await
        .expect("apply delayed stale pending upsert");

    let resolved = manager
        .load_spec(task_id)
        .await
        .expect("load causally resolved task");
    assert_eq!(resolved.state, WorkloadPhase::Running);
    assert_eq!(resolved.task_epoch, running.task_epoch);
    assert_eq!(resolved.phase_version, running.phase_version);
}

#[tokio::test]
async fn compact_status_upsert_updates_existing_task_without_dropping_definition() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let mut pulling = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Pulling,
        2,
        5,
        now.to_rfc3339(),
    );
    pulling.command = vec!["sleep".to_string(), "30".to_string()];
    pulling.cpu_millis = 250;
    pulling.memory_bytes = 128 * 1_024 * 1_024;

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(pulling.clone())))
        .await
        .expect("apply pulling upsert");

    let mut status = build_remote_task_status(&pulling);
    status.phase_reason = Some("backing off".to_string());
    status.phase_progress = Some("retry 2/3".to_string());
    status.updated_at = (now + chrono::Duration::seconds(10)).to_rfc3339();

    manager
        .handle_event(WorkloadEvent::UpsertStatus(Box::new(status)))
        .await
        .expect("apply compact status update");

    let resolved = manager
        .load_spec(task_id)
        .await
        .expect("load merged pulling task");
    assert_eq!(resolved.state, WorkloadPhase::Pulling);
    assert_eq!(resolved.phase_reason.as_deref(), Some("backing off"));
    assert_eq!(resolved.phase_progress.as_deref(), Some("retry 2/3"));
    assert_eq!(
        resolved.command,
        vec!["sleep".to_string(), "30".to_string()]
    );
    assert_eq!(resolved.cpu_millis, 250);
    assert_eq!(resolved.memory_bytes, 128 * 1_024 * 1_024);
}

#[tokio::test]
async fn late_full_spec_fills_definition_after_status_placeholder() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let mut running = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Running,
        4,
        7,
        now.to_rfc3339(),
    );
    running.command = vec!["server".to_string(), "--foreground".to_string()];
    running.cpu_millis = 700;
    running.memory_bytes = 512 * 1_024 * 1_024;

    let status = build_remote_task_status(&running);
    manager
        .handle_event(WorkloadEvent::UpsertStatus(Box::new(status)))
        .await
        .expect("apply compact running status first");

    let placeholder = manager
        .load_spec(task_id)
        .await
        .expect("load placeholder task");
    assert_eq!(placeholder.state, WorkloadPhase::Running);
    assert!(placeholder.command.is_empty());
    assert_eq!(placeholder.cpu_millis, 0);

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(running.clone())))
        .await
        .expect("apply late full task definition");

    let resolved = manager
        .load_spec(task_id)
        .await
        .expect("load resolved task");
    assert_eq!(resolved.state, WorkloadPhase::Running);
    assert_eq!(
        resolved.command,
        vec!["server".to_string(), "--foreground".to_string()]
    );
    assert_eq!(resolved.cpu_millis, 700);
    assert_eq!(resolved.memory_bytes, 512 * 1_024 * 1_024);
}

#[tokio::test]
async fn dirty_gossip_flush_keeps_definition_and_latest_status() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let mut pulling = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Pulling,
        6,
        3,
        now.to_rfc3339(),
    );
    pulling.command = vec!["pull".to_string(), "image".to_string()];

    let mut status = build_remote_task_status(&pulling);
    status.phase_progress = Some("retry 1/2".to_string());
    status.updated_at = (now + chrono::Duration::seconds(10)).to_rfc3339();

    let mut newer_status = status.clone();
    newer_status.phase_progress = Some("retry 2/2".to_string());
    newer_status.updated_at = (now + chrono::Duration::seconds(20)).to_rfc3339();

    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(pulling.clone())))
        .await
        .expect("buffer full task definition");
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertStatus(Box::new(status)))
        .await
        .expect("buffer intermediate task status");
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertStatus(Box::new(newer_status.clone())))
        .await
        .expect("buffer latest task status");

    let _ = manager
        .flush_dirty_gossip_events()
        .await
        .expect("flush dirty gossip");

    let first = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive buffered definition");
    let second = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive buffered latest status");

    match first {
        Message::Workload {
            event: WorkloadEvent::UpsertSpec(spec),
            ..
        } => {
            assert_eq!(spec.id, task_id);
            assert_eq!(spec.command, vec!["pull".to_string(), "image".to_string()]);
        }
        _ => panic!("unexpected first flushed message"),
    }

    match second {
        Message::Workload {
            event: WorkloadEvent::UpsertStatus(status),
            ..
        } => {
            assert_eq!(status.id, task_id);
            assert_eq!(status.phase_progress.as_deref(), Some("retry 2/2"));
        }
        _ => panic!("unexpected second flushed message"),
    }

    let third =
        tokio::time::timeout(std::time::Duration::from_millis(20), manager.core.rx.recv()).await;
    assert!(
        third.is_err(),
        "dirty gossip flush should collapse intermediate workload updates"
    );
}

#[tokio::test]
async fn service_creating_and_running_updates_emit_compact_progress_only() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let service_owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
        "svc", "api", 1,
    )));

    let service_task_id = Uuid::new_v4();
    let mut creating = build_remote_task_spec(
        service_task_id,
        manager.local_node_id,
        WorkloadPhase::Creating,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    creating.owner = service_owner.clone();
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(creating)))
        .await
        .expect("record creating update");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush after creating update"),
        "service creating update should emit compact progress"
    );
    let outbound = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive service progress after creating update");
    match outbound {
        Message::Workload {
            event: WorkloadEvent::UpsertServiceProgress(progress),
            ..
        } => {
            assert_eq!(progress.service_name, "svc");
            assert_eq!(progress.counts.starting, 1);
            assert_eq!(progress.counts.running, 0);
            assert_eq!(progress.observed_total(), 1);
        }
        _ => panic!("service creating update should only emit progress"),
    }

    let mut running = build_remote_task_spec(
        service_task_id,
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        2,
        Utc::now().to_rfc3339(),
    );
    running.owner = service_owner;
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(running)))
        .await
        .expect("record running update");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush after running update"),
        "service running update should emit compact progress"
    );
    let outbound = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive service progress after running update");
    match outbound {
        Message::Workload {
            event: WorkloadEvent::UpsertServiceProgress(progress),
            ..
        } => {
            assert_eq!(progress.service_name, "svc");
            assert_eq!(progress.counts.starting, 0);
            assert_eq!(progress.counts.running, 1);
            assert_eq!(progress.observed_total(), 1);
        }
        _ => panic!("service running update should only emit progress"),
    }
}

#[tokio::test]
async fn duplicate_service_progress_does_not_refresh_timestamp_or_gossip() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let service_name = "svc";
    let task_id = Uuid::new_v4();
    let service_owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
        service_name,
        "api",
        1,
    )));

    let mut running = build_remote_task_spec(
        task_id,
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        2,
        Utc::now().to_rfc3339(),
    );
    running.owner = service_owner.clone();
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(running)))
        .await
        .expect("record initial running progress");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush initial running progress"),
        "initial running progress should emit compact progress"
    );
    let outbound = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive initial compact progress");
    let progress_id = match outbound {
        Message::Workload {
            event: WorkloadEvent::UpsertServiceProgress(progress),
            ..
        } => {
            assert_eq!(progress.service_name, service_name);
            assert_eq!(progress.counts.running, 1);
            progress.id
        }
        _ => panic!("initial running progress should emit compact progress"),
    };
    manager
        .local_state
        .dirty_gossip_workloads
        .lock()
        .await
        .clear();

    let before = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(progress_id))
        .expect("load initial compact progress")
        .and_then(|snapshot| select_best_service_generation_progress_record(snapshot.as_slice()))
        .expect("initial compact progress should be stored");
    let updated_at_before = before.updated_at.clone();
    let change_clock_before = manager.core.store.change_clock();

    let mut duplicate = build_remote_task_spec(
        task_id,
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        3,
        (Utc::now() + ChronoDuration::seconds(30)).to_rfc3339(),
    );
    duplicate.owner = service_owner;
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(duplicate)))
        .await
        .expect("record duplicate running progress");
    assert!(
        !manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush duplicate running progress"),
        "duplicate running progress should not emit compact progress"
    );

    let extra =
        tokio::time::timeout(std::time::Duration::from_millis(20), manager.core.rx.recv()).await;
    assert!(
        extra.is_err(),
        "duplicate running progress should not enqueue outbound gossip"
    );
    let after = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(progress_id))
        .expect("reload compact progress after duplicate")
        .and_then(|snapshot| select_best_service_generation_progress_record(snapshot.as_slice()))
        .expect("compact progress should remain stored");

    assert_eq!(after.updated_at, updated_at_before);
    assert_eq!(after.counts, before.counts);
    assert_eq!(manager.core.store.change_clock(), change_clock_before);
}

#[tokio::test]
async fn inbound_timestamp_only_service_progress_does_not_move_workload_root() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let service_name = "svc";
    let service_id = crate::services::types::compute_service_id(service_name);

    let mut progress = ServiceGenerationProgressRecord::new(
        service_id,
        service_name,
        0,
        manager.local_node_id,
        "local",
        Utc::now().to_rfc3339(),
    );
    progress.add_phase(&WorkloadPhase::Running);
    manager
        .handle_event(WorkloadEvent::UpsertServiceProgress(Box::new(
            progress.clone(),
        )))
        .await
        .expect("apply initial inbound progress");

    let root_after_initial = manager
        .core
        .store
        .root_digest()
        .await
        .expect("read current store root");
    let clock_after_initial = manager.core.store.change_clock();
    let stored = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(progress.id))
        .expect("load initial inbound progress")
        .and_then(|snapshot| select_best_service_generation_progress_record(snapshot.as_slice()))
        .expect("initial inbound progress should be stored");

    progress.updated_at = (Utc::now() + ChronoDuration::seconds(30)).to_rfc3339();
    manager
        .handle_event(WorkloadEvent::UpsertServiceProgress(Box::new(progress)))
        .await
        .expect("apply timestamp-only inbound progress");

    let after = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(stored.id))
        .expect("reload inbound progress")
        .and_then(|snapshot| select_best_service_generation_progress_record(snapshot.as_slice()))
        .expect("inbound progress should remain stored");
    assert_eq!(after.updated_at, stored.updated_at);
    assert_eq!(after.counts, stored.counts);
    assert_eq!(
        manager
            .core
            .store
            .root_digest()
            .await
            .expect("read current store root"),
        root_after_initial
    );
    assert_eq!(manager.core.store.change_clock(), clock_after_initial);
}

#[tokio::test]
async fn inbound_timestamp_only_task_spec_does_not_move_workload_root() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let remote_node_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let spec = build_remote_task_spec(
        task_id,
        remote_node_id,
        WorkloadPhase::Running,
        1,
        2,
        Utc::now().to_rfc3339(),
    );

    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(spec.clone())))
        .await
        .expect("apply initial inbound task spec");

    let root_after_initial = manager
        .core
        .store
        .root_digest()
        .await
        .expect("read current store root");
    let clock_after_initial = manager.core.store.change_clock();
    let stored = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(task_id))
        .expect("load initial inbound task spec")
        .and_then(|snapshot| select_best_workload_value(snapshot.as_slice()))
        .expect("initial inbound task spec should be stored");

    let mut timestamp_only = spec.clone();
    timestamp_only.updated_at = (Utc::now() + ChronoDuration::seconds(30)).to_rfc3339();
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(timestamp_only)))
        .await
        .expect("apply timestamp-only inbound task spec");

    let after = manager
        .core
        .store
        .get_snapshot(&UuidKey::from(task_id))
        .expect("reload inbound task spec")
        .and_then(|snapshot| select_best_workload_value(snapshot.as_slice()))
        .expect("inbound task spec should remain stored");
    assert_eq!(after.updated_at, stored.updated_at);
    assert_eq!(
        manager
            .core
            .store
            .root_digest()
            .await
            .expect("read current store root"),
        root_after_initial
    );
    assert_eq!(manager.core.store.change_clock(), clock_after_initial);
}

#[tokio::test]
async fn service_progress_cleanup_tombstones_stale_generations() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let service_name = "svc";
    let service_id = crate::services::types::compute_service_id(service_name);

    let epoch_one_progress_id =
        compute_service_generation_progress_id(service_id, 1, manager.local_node_id);
    let mut epoch_one = build_remote_task_spec(
        Uuid::new_v4(),
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    epoch_one.owner = Some(WorkloadOwner::ServiceReplica(
        WorkloadServiceMetadata::new(service_name, "api", 1).with_service_epoch(1),
    ));
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(epoch_one)))
        .await
        .expect("record first generation progress");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush first generation progress"),
        "first generation should publish compact progress"
    );
    let _ = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive first generation progress");
    assert!(
        manager
            .core
            .store
            .get_snapshot(&UuidKey::from(epoch_one_progress_id))
            .expect("load first generation progress")
            .is_some(),
        "first generation progress should be stored before cleanup"
    );

    let mut epoch_four = build_remote_task_spec(
        Uuid::new_v4(),
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    epoch_four.owner = Some(WorkloadOwner::ServiceReplica(
        WorkloadServiceMetadata::new(service_name, "api", 1).with_service_epoch(4),
    ));
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(epoch_four)))
        .await
        .expect("record fourth generation progress");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush fourth generation progress"),
        "newer generation should publish compact progress"
    );
    let _ = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive fourth generation progress");
    assert!(
        manager
            .core
            .store
            .get_snapshot(&UuidKey::from(epoch_one_progress_id))
            .expect("load cleaned first generation progress")
            .is_none(),
        "progress older than the retained generation window should be tombstoned"
    );

    let mut stale_inbound_progress = crate::workload::model::ServiceGenerationProgressRecord::new(
        service_id,
        service_name,
        1,
        manager.local_node_id,
        "local",
        Utc::now().to_rfc3339(),
    );
    stale_inbound_progress.add_phase(&WorkloadPhase::Running);
    manager
        .handle_event(WorkloadEvent::UpsertServiceProgress(Box::new(
            stale_inbound_progress,
        )))
        .await
        .expect("ignore stale inbound service progress");
    assert!(
        manager
            .core
            .store
            .get_snapshot(&UuidKey::from(epoch_one_progress_id))
            .expect("reload cleaned first generation after inbound stale progress")
            .is_none(),
        "stale inbound progress should not recreate a tombstoned generation row"
    );

    manager
        .local_state
        .dirty_gossip_workloads
        .lock()
        .await
        .clear();

    let mut late_epoch_one = build_remote_task_spec(
        Uuid::new_v4(),
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        1,
        Utc::now().to_rfc3339(),
    );
    late_epoch_one.owner = Some(WorkloadOwner::ServiceReplica(
        WorkloadServiceMetadata::new(service_name, "api", 1).with_service_epoch(1),
    ));
    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(late_epoch_one)))
        .await
        .expect("record late stale generation progress");
    assert!(
        !manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush stale generation progress"),
        "late progress from a cleaned generation should not be gossiped"
    );
    assert!(
        manager
            .core
            .store
            .get_snapshot(&UuidKey::from(epoch_one_progress_id))
            .expect("reload cleaned first generation progress")
            .is_none(),
        "late stale progress should not recreate the cleaned row"
    );
}

#[tokio::test]
async fn standalone_running_update_still_enters_workload_gossip() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let running = build_remote_task_spec(
        Uuid::new_v4(),
        manager.local_node_id,
        WorkloadPhase::Running,
        1,
        2,
        Utc::now().to_rfc3339(),
    );

    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(running.clone())))
        .await
        .expect("record standalone running update");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush standalone running update"),
        "standalone running update should retain normal gossip coverage"
    );

    let outbound = manager
        .core
        .rx
        .recv()
        .await
        .expect("receive standalone running gossip");
    match outbound {
        Message::Workload {
            event: WorkloadEvent::UpsertSpec(spec),
            ..
        } => {
            assert_eq!(spec.id, running.id);
            assert_eq!(spec.state, WorkloadPhase::Running);
            assert!(spec.owner.is_none());
        }
        _ => panic!("unexpected outbound message for standalone running update"),
    }
}

#[tokio::test]
async fn service_failure_update_still_enters_workload_gossip() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let mut failed = build_remote_task_spec(
        Uuid::new_v4(),
        manager.local_node_id,
        WorkloadPhase::Failed,
        1,
        2,
        Utc::now().to_rfc3339(),
    );
    failed.owner = Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
        "svc", "api", 1,
    )));

    manager
        .enqueue_gossip_best_effort(WorkloadEvent::UpsertSpec(Box::new(failed.clone())))
        .await
        .expect("record service failure update");
    assert!(
        manager
            .flush_dirty_gossip_events()
            .await
            .expect("flush service failure update"),
        "service failure update should retain normal repair coverage"
    );

    let mut saw_spec = false;
    let mut saw_progress = false;
    for _ in 0..2 {
        let outbound = manager
            .core
            .rx
            .recv()
            .await
            .expect("receive service failure gossip");
        match outbound {
            Message::Workload {
                event: WorkloadEvent::UpsertSpec(spec),
                ..
            } => {
                assert_eq!(spec.id, failed.id);
                assert_eq!(spec.state, WorkloadPhase::Failed);
                assert!(spec.service_owner().is_some());
                saw_spec = true;
            }
            Message::Workload {
                event: WorkloadEvent::UpsertServiceProgress(progress),
                ..
            } => {
                assert_eq!(progress.service_name, "svc");
                assert_eq!(progress.counts.terminal, 1);
                saw_progress = true;
            }
            _ => panic!("unexpected outbound message for service failure update"),
        }
    }
    assert!(saw_spec, "service failure should keep full repair gossip");
    assert!(
        saw_progress,
        "service failure should refresh compact progress"
    );
}

#[tokio::test]
async fn stale_delta_write_does_not_override_newer_gossip_upsert() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now();

    let gossip_running = build_remote_task_spec(
        task_id,
        remote_node,
        WorkloadPhase::Running,
        5,
        11,
        now.to_rfc3339(),
    );
    manager
        .handle_event(WorkloadEvent::UpsertSpec(Box::new(gossip_running.clone())))
        .await
        .expect("apply newer gossip upsert");

    let stale_delta = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "remote-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Pending,
        phase_reason: None,
        phase_progress: None,
        created_at: now.to_rfc3339(),
        updated_at: (now + chrono::Duration::seconds(120)).to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id: remote_node,
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: gossip_running.task_epoch,
        phase_version: gossip_running.phase_version.saturating_sub(1),
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    let (remote_db, _remote_dir) = temp_db("tasks-sync-delta");
    let remote_store =
        open_workload_store(remote_db, Uuid::new_v4()).expect("open remote workload store");
    remote_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild remote workload store");
    remote_store
        .upsert(&UuidKey::from(task_id), stale_delta.into())
        .await
        .expect("write stale value to remote store");

    let remote_ranges = remote_store
        .page_range_summary()
        .await
        .expect("remote page ranges");
    let (regs, tombs) = remote_store
        .export_page_ranges_delta(&remote_ranges)
        .expect("export remote delta");
    manager
        .core
        .store
        .apply_delta_chunk_update_mst(regs, tombs)
        .await
        .expect("apply stale delta to local store");

    let resolved = manager
        .load_spec(task_id)
        .await
        .expect("load causally resolved task");
    assert_eq!(resolved.state, WorkloadPhase::Running);
    assert_eq!(resolved.task_epoch, gossip_running.task_epoch);
    assert_eq!(resolved.phase_version, gossip_running.phase_version);
}

#[tokio::test]
async fn teardown_local_attachment_records_preserves_remote_rows() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let local_network = Uuid::new_v4();
    let remote_network = Uuid::new_v4();
    let remote_node = Uuid::new_v4();

    let local_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, local_network),
        task_id,
        node_id: manager.local_node_id,
        instance_id: format!("mantissa-{task_id}"),
        network_id: local_network,
        task_updated_at: Some(Utc::now().to_rfc3339()),
        requested_ip: Some("10.78.0.2".to_string()),
        assigned_ip: Some("10.78.0.2".to_string()),
        mac: Some("02:11:22:33:44:66".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });
    let remote_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, remote_network),
        task_id,
        node_id: remote_node,
        instance_id: format!("mantissa-{task_id}"),
        network_id: remote_network,
        task_updated_at: Some(Utc::now().to_rfc3339()),
        requested_ip: Some("10.78.0.3".to_string()),
        assigned_ip: Some("10.78.0.3".to_string()),
        mac: Some("02:11:22:33:44:77".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });

    network_registry
        .upsert_attachment(local_attachment)
        .await
        .expect("insert local attachment");
    network_registry
        .upsert_attachment(remote_attachment)
        .await
        .expect("insert remote attachment");

    manager
        .teardown_local_attachment_records(task_id)
        .await
        .expect("teardown local attachment records");

    let remaining = network_registry
        .list_attachments_for_task(task_id)
        .expect("list remaining attachments");
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].node_id, remote_node);
}

#[tokio::test]
async fn repair_runtime_attachments_purges_unowned_local_rows() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();

    let remote_value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "remote-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        command: vec![],
        tty: false,
        node_id: remote_node,
        node_name: "remote-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network_id],
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), remote_value.into())
        .await
        .expect("insert remote task value");

    let stale_local_attachment = NetworkAttachmentValue::new(NetworkAttachmentDraft {
        id: crate::network::types::compute_network_attachment_id(task_id, network_id),
        task_id,
        node_id: manager.local_node_id,
        instance_id: format!("mantissa-{task_id}"),
        network_id,
        task_updated_at: Some(now),
        requested_ip: Some("10.79.0.2".to_string()),
        assigned_ip: Some("10.79.0.2".to_string()),
        mac: Some("02:11:22:33:44:88".to_string()),
        state: NetworkAttachmentState::Ready,
        error: None,
        traffic_published: true,
        service_name: Some("svc".to_string()),
        template_name: Some("backend".to_string()),
    });
    network_registry
        .upsert_attachment(stale_local_attachment)
        .await
        .expect("insert stale local attachment");

    manager
        .repair_runtime_attachments()
        .await
        .expect("repair runtime attachments");

    assert!(
        network_registry
            .list_attachments_for_task(task_id)
            .expect("list attachments after repair")
            .is_empty(),
        "repair should remove local attachment rows for tasks now owned by remote nodes"
    );
}

#[tokio::test]
async fn repair_runtime_attachments_purges_rows_without_a_runtime_instance() {
    let (manager, _scheduler, _mock_cm, network_registry) = setup_manager().await;

    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let now = Utc::now().to_rfc3339();
    let local_value = WorkloadValue::new(WorkloadValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "stopped-local-task".to_string(),
        image: "img".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: now.clone(),
        updated_at: now.clone(),
        command: vec![],
        tty: false,
        node_id: manager.local_node_id,
        node_name: "local-node".to_string(),
        slot_ids: vec![1],
        networks: vec![network_id],
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    });
    manager
        .core
        .store
        .upsert(&UuidKey::from(task_id), local_value.into())
        .await
        .expect("insert local task value");

    network_registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network_id),
            task_id,
            node_id: manager.local_node_id,
            instance_id: format!("mantissa-{task_id}"),
            network_id,
            task_updated_at: Some(now),
            requested_ip: Some("10.80.0.2".to_string()),
            assigned_ip: Some("10.80.0.2".to_string()),
            mac: Some("02:11:22:33:44:99".to_string()),
            state: NetworkAttachmentState::Ready,
            error: None,
            traffic_published: true,
            service_name: Some("svc".to_string()),
            template_name: Some("backend".to_string()),
        }))
        .await
        .expect("insert stale local attachment");

    manager
        .repair_runtime_attachments()
        .await
        .expect("repair runtime attachments");

    assert!(
        network_registry
            .list_attachments_for_task(task_id)
            .expect("list attachments after repair")
            .is_empty(),
        "repair should remove attachment rows whose runtime instance is gone"
    );
}

#[tokio::test]
async fn attachment_ready_triggers_forwarding_event() {
    let (event_tx, mut event_rx) = mpsc::unbounded_channel();
    let (manager, scheduler, _mock_cm, network_registry) =
        setup_manager_with_forwarding(Some(event_tx), None).await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "forwarding-net".to_string(),
        description: "forwarding network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.55.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "with-forwarding".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let _specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start networked task");

    let event = event_rx
        .recv()
        .await
        .expect("forwarding event should be emitted");
    match event {
        ForwardingEvent::AttachmentReady { network_id } => assert_eq!(network_id, spec.id),
        ForwardingEvent::TrafficPublicationChanged { network_id } => panic!(
            "non-service workload should not emit a traffic publication refresh event: {network_id}"
        ),
    }
}

#[tokio::test]
async fn runtime_attachments_reconcile_removes_stale_entries() {
    let (manager, scheduler, _mock_cm, network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec_a = NetworkSpecValue::new(NetworkSpecDraft {
        name: "net-a".to_string(),
        description: "network a".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.43.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    let spec_b = NetworkSpecValue::new(NetworkSpecDraft {
        name: "net-b".to_string(),
        description: "network b".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.44.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });

    network_registry
        .upsert_spec(spec_a.clone())
        .await
        .expect("upsert network a");
    network_registry
        .upsert_spec(spec_b.clone())
        .await
        .expect("upsert network b");

    let peer_state_a = NetworkPeerStateValue::new(
        spec_a.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    let peer_state_b = NetworkPeerStateValue::new(
        spec_b.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state_a)
        .await
        .expect("upsert peer a");
    network_registry
        .upsert_peer_state(peer_state_b)
        .await
        .expect("upsert peer b");

    let request = WorkloadStartRequest {
        name: "two-nets".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec_a.id, spec_b.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start batch with two networks");
    let task_spec = specs
        .pop()
        .expect("task created with two network attachments");

    let instance_id = {
        let guard = manager.local_state.local_instances.lock().await;
        guard
            .get(&task_spec.id)
            .cloned()
            .expect("instance id recorded")
    };

    let initial = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list initial attachments");
    assert_eq!(initial.len(), 2);

    manager
        .ensure_runtime_attachments(task_spec.id, &instance_id, &[spec_a.id], None)
        .await
        .expect("reconcile attachments");

    let reconciled = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list reconciled attachments");
    assert_eq!(reconciled.len(), 1);
    assert_eq!(reconciled[0].network_id, spec_a.id);
    assert_eq!(reconciled[0].state, NetworkAttachmentState::Ready);
}

#[tokio::test]
async fn runtime_attachments_retry_transient_provision_errors() {
    let provisioner = Arc::new(RetryingAttachmentProvisioner::new(1));
    let attachment_override: Arc<dyn AttachmentProvisionerApi> = provisioner.clone();
    let (manager, scheduler, mock_cm, network_registry) =
        setup_manager_with_forwarding(None, Some(attachment_override)).await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "retry-net".to_string(),
        description: "retry network".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.47.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });
    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "retry-net-task".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let specs = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("task should converge after transient attachment race");
    assert_eq!(specs.len(), 1);

    let task_spec = &specs[0];
    let attachments = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments");
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0].state, NetworkAttachmentState::Ready);

    let ensure_calls = provisioner.ensure_calls.lock().await.clone();
    assert!(
        ensure_calls.len() >= 2,
        "expected one retry after transient attachment failure"
    );

    let inspect_calls = mock_cm.inspect_calls.lock().await.clone();
    assert!(
        inspect_calls.len() >= 2,
        "expected inspect refresh while retrying transient attachment provisioning"
    );
}

/// Runs real attachment provisioning in private namespaces for the node and the workload.
#[cfg(target_os = "linux")]
#[test]
fn runtime_attachments_real_provisioning_runs_when_enabled() -> Result<()> {
    if std::env::var("MANTISSA_RUN_NETWORKING_TESTS").as_deref() != Ok("1") {
        return Ok(());
    }

    // Keep the host's network namespace intact even if a test assertion fails.
    std::thread::spawn(|| {
        nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)?;
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?
            .block_on(provision_workload_on_test_bridge())
    })
    .join()
    .expect("join the attachment provisioning test thread")
}

/// Builds the bridge that a node controller would normally create before launching the workload.
#[cfg(target_os = "linux")]
async fn provision_workload_on_test_bridge() -> Result<()> {
    let provisioner = Arc::new(AttachmentProvisioner::new()?);
    let (manager, scheduler, backend, network_registry) =
        setup_manager_with_forwarding(None, Some(provisioner)).await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let spec = NetworkSpecValue::new(NetworkSpecDraft {
        name: "real-net".to_string(),
        description: "real networking".to_string(),
        driver: NetworkDriver::Vxlan,
        subnet_cidr: "10.46.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: vec![],
    });

    let (connection, handle, _) = rtnetlink::new_connection()?;
    tokio::spawn(connection);
    let bridge = crate::network::naming::bridge_name(spec.id);
    handle
        .link()
        .add(rtnetlink::LinkBridge::new(&bridge).up().build())
        .execute()
        .await?;

    // The provisioner's netlink socket stays bound to the node. Give the mock runtime a real
    // workload namespace so the kernel can move the other end of the veth into it.
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET)?;
    backend.network_targets.lock().await.insert(
        spec.id,
        RuntimeAttachmentTarget::NetworkNamespacePid(nix::unistd::gettid().as_raw()),
    );

    network_registry
        .upsert_spec(spec.clone())
        .await
        .expect("upsert network spec");

    let peer_state = NetworkPeerStateValue::new(
        spec.id,
        manager.local_node_id,
        "local-node",
        NetworkPeerState::Ready,
        None,
    );
    network_registry
        .upsert_peer_state(peer_state)
        .await
        .expect("upsert peer state");

    let request = WorkloadStartRequest {
        name: "real-net-task".into(),
        execution: ResolvedExecutionSpec {
            networks: vec![spec.id],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: None,
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let mut specs = manager.start_workloads_batch(vec![request]).await?;
    let task_spec = specs.remove(0);
    let attachments = network_registry
        .list_attachments_for_task(task_spec.id)
        .expect("list attachments");

    assert_eq!(attachments.len(), 1);
    let attachment = &attachments[0];
    assert_eq!(attachment.network_id, spec.id);
    assert_eq!(attachment.state, NetworkAttachmentState::Ready);

    let requested = manager
        .request_workload_stop(task_spec.id)
        .await
        .expect("request stop real networked task");
    manager
        .reconcile_local_task(requested)
        .await
        .expect("reconcile stop real networked task");
    Ok(())
}

#[test]
fn scheduling_retry_budget_stays_wide_for_untargeted_starts() {
    let intents = vec![StartIntent {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        index: 0,
        id: Uuid::new_v4(),
        name: "untargeted".into(),
        image: "img".into(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        required_runtime_features: Vec::new(),
        preassigned_slots: Vec::new(),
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
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
        allowed_volume_nodes: None,
    }];

    assert_eq!(scheduling_retry_max_attempts_for_intents(&intents), 30);
}

#[test]
fn scheduling_retry_budget_is_shorter_for_targeted_starts() {
    let intents = vec![StartIntent {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        index: 0,
        id: Uuid::new_v4(),
        name: "targeted".into(),
        image: "img".into(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        required_runtime_features: Vec::new(),
        preassigned_slots: Vec::new(),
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
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: Some(Uuid::new_v4()),
        allowed_volume_nodes: None,
    }];

    assert_eq!(scheduling_retry_max_attempts_for_intents(&intents), 8);
}

#[tokio::test]
async fn scheduling_retry_limit_override_fast_fails_retryable_errors() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let request = WorkloadStartRequest {
        name: "network-blocked".into(),
        execution: ResolvedExecutionSpec {
            cpu_millis: 100,
            networks: vec![Uuid::new_v4()],
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            "demo-service",
            "api",
            1,
        ))),
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let result = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        manager.start_workloads_batch_with_scheduling_retry_limit(vec![request], Some(1)),
    )
    .await
    .expect("override should fail without waiting for the default retry window")
    .expect_err("network-blocked start should fail");

    assert!(workload_start_error_is_retryable(&result));
}

#[tokio::test]
async fn workload_start_retryable_includes_capacity_shortage_for_controllers() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 256 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");
    let snapshot = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("scheduler snapshot");
    scheduler
        .reserve_slots(
            snapshot.version,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: manager.local_node_id,
                task_id: Some(Uuid::new_v4()),
                group_id: None,
            }],
        )
        .await
        .expect("reserve the only slot");
    let request = WorkloadStartRequest {
        name: "capacity-blocked".into(),
        execution: ResolvedExecutionSpec {
            cpu_millis: 100,
            memory_bytes: 64 * 1_024 * 1_024,
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let result = manager
        .start_workloads_batch(vec![request])
        .await
        .expect_err("capacity-blocked start should fail without slots");

    assert!(
        workload_start_error_is_retryable(&result),
        "higher-level controllers should keep workloads pending while capacity drains"
    );

    let cause = result
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .expect("capacity scheduling error");
    assert!(
        matches!(
            cause,
            SchedulingError::NoCapacityAcrossCluster
                | SchedulingError::InsufficientCapacityForBatch
        ),
        "fully reserved local capacity should surface a concrete capacity scheduling error"
    );
}

#[tokio::test]
async fn workload_start_service_requeue_excludes_capacity_shortage() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 256 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");
    let snapshot = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("scheduler snapshot");
    scheduler
        .reserve_slots(
            snapshot.version,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: manager.local_node_id,
                task_id: Some(Uuid::new_v4()),
                group_id: None,
            }],
        )
        .await
        .expect("reserve the only slot");
    let request = WorkloadStartRequest {
        name: "capacity-blocked".into(),
        execution: ResolvedExecutionSpec {
            cpu_millis: 100,
            memory_bytes: 64 * 1_024 * 1_024,
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let result = manager
        .start_workloads_batch(vec![request])
        .await
        .expect_err("capacity-blocked start should fail without slots");

    assert!(
        !workload_start_error_requires_service_requeue(&result),
        "services should consume rollout failure budget for pure capacity starvation"
    );
    assert!(
        workload_start_error_consumes_service_failure_budget(&result),
        "capacity starvation should consume the service failure budget"
    );
}

#[tokio::test]
async fn workload_start_attempt_exhaustion_is_retryable_for_service_shards() {
    let result = anyhow::Error::new(WorkloadStartAttemptsExhausted::new(5));

    assert!(
        workload_start_error_is_retryable(&result),
        "controller-level workload starts should retry generic transaction exhaustion"
    );
    assert!(
        workload_start_error_requires_service_requeue(&result),
        "service launches should keep deploying after generic start-loop exhaustion"
    );
    assert!(
        !workload_start_error_consumes_service_failure_budget(&result),
        "generic start-loop exhaustion is contention, not a capacity verdict"
    );
    assert!(
        !workload_start_error_is_terminal_service_launch(&result),
        "generic start-loop exhaustion should not terminally fail a service generation"
    );
    assert_eq!(
        classify_service_shard_assignment_failure(&result),
        ServiceShardAssignmentFailureClass::Retryable,
        "remote shard coordinators must not send generic contention back as hard failure"
    );
}

/// A missing target scheduler view should keep the service queued until replication catches up.
#[test]
fn missing_target_scheduler_view_requeues_service_launch() {
    let target_node = Uuid::new_v4();
    let result = anyhow::Error::new(SchedulingError::TargetSchedulerViewMissing {
        task: "api".to_string(),
        target_node,
    });

    assert!(workload_start_error_is_retryable(&result));
    assert!(workload_start_error_requires_service_requeue(&result));
    assert!(!workload_start_error_consumes_service_failure_budget(
        &result
    ));
    assert!(!workload_start_error_is_terminal_service_launch(&result));
    assert_eq!(
        classify_service_shard_assignment_failure(&result),
        ServiceShardAssignmentFailureClass::Retryable
    );
}

/// A genuinely unavailable target should retain the existing hard shard failure behavior.
#[test]
fn unavailable_target_remains_hard_service_shard_failure() {
    let result = anyhow::Error::new(SchedulingError::TargetNodeUnavailable {
        task: "api".to_string(),
        target_node: Uuid::new_v4(),
    });

    assert!(workload_start_error_is_retryable(&result));
    assert!(!workload_start_error_requires_service_requeue(&result));
    assert!(!workload_start_error_consumes_service_failure_budget(
        &result
    ));
    assert!(!workload_start_error_is_terminal_service_launch(&result));
    assert_eq!(
        classify_service_shard_assignment_failure(&result),
        ServiceShardAssignmentFailureClass::Hard
    );
}

#[tokio::test]
async fn start_tasks_batch_rejects_unsupported_local_execution_platform() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");
    let request = WorkloadStartRequest {
        name: "microvm-task".into(),
        execution: ResolvedExecutionSpec {
            cpu_millis: 100,
            memory_bytes: 64 * 1_024 * 1_024,
            ..empty_resolved_execution("img")
        },
        execution_platform: ExecutionPlatform::MicroVm,
        isolation_mode: crate::workload::model::IsolationMode::Sandboxed,
        isolation_profile: Some("vm-default".into()),
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    let result = manager
        .start_workloads_batch(vec![request])
        .await
        .expect_err("unsupported local runtime class should fail");

    assert!(
        !workload_start_error_is_retryable(&result),
        "runtime requirement failures should not enter the retry loop"
    );

    let cause = result
        .chain()
        .find_map(|cause| cause.downcast_ref::<SchedulingError>())
        .expect("runtime scheduling error");
    match cause {
        SchedulingError::RuntimeRequirementsBlocked {
            task,
            execution_platform,
            isolation_mode,
            isolation_profile,
            feature_flags,
        } => {
            assert_eq!(task, "microvm-task");
            assert_eq!(*execution_platform, "microvm");
            assert_eq!(*isolation_mode, "sandboxed");
            assert_eq!(isolation_profile.as_deref(), Some("vm-default"));
            assert!(
                feature_flags.is_empty(),
                "plain runtime-class mismatch should not invent extra feature requirements"
            );
        }
        other => panic!("unexpected scheduling error: {other:?}"),
    }
}

#[tokio::test]
async fn remote_prepare_feedback_records_and_clears_retryable_peer_backoff() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let peer_id = Uuid::new_v4();

    manager
        .local_state
        .remote_prepare_feedback
        .record_retryable_failure(peer_id);
    let first = manager.local_state.remote_prepare_feedback.snapshot();
    let first_feedback = first
        .get(&peer_id)
        .expect("peer feedback after first failure");
    let first_reject_until = manager
        .local_state
        .remote_prepare_feedback
        .reject_until(peer_id)
        .expect("peer backoff deadline after first failure");
    assert_eq!(first_feedback.consecutive_failures, 1);

    manager
        .local_state
        .remote_prepare_feedback
        .record_retryable_failure(peer_id);
    let second = manager.local_state.remote_prepare_feedback.snapshot();
    let second_feedback = second
        .get(&peer_id)
        .expect("peer feedback after second failure");
    let second_reject_until = manager
        .local_state
        .remote_prepare_feedback
        .reject_until(peer_id)
        .expect("peer backoff deadline after second failure");
    assert_eq!(second_feedback.consecutive_failures, 2);
    assert!(
        second_reject_until > first_reject_until,
        "later retryable failures should extend peer backoff"
    );

    manager
        .local_state
        .remote_prepare_feedback
        .clear_success(peer_id);
    assert!(
        !manager
            .local_state
            .remote_prepare_feedback
            .snapshot()
            .contains_key(&peer_id),
        "successful prepare should clear peer backoff immediately"
    );
}

#[tokio::test]
async fn remote_prepare_rejection_updates_digest_cache_and_backoff() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let peer_id = Uuid::new_v4();
    let rejection = RemotePrepareRejection {
        reason: RemotePrepareRejectionReason::InsufficientResources,
        digest: crate::scheduler::digest::SchedulerDigestValue {
            node_id: peer_id,
            snapshot_version: 7,
            updated_at_unix_ms: 123_456,
            free_slot_count: 1,
            free_cpu_millis: 500,
            free_memory_bytes: 512 * 1024 * 1024,
            largest_free_slot_cpu_millis: 500,
            largest_free_slot_memory_bytes: 512 * 1024 * 1024,
            gpu_capacity: Vec::new(),
            gpu_runtime_ready: true,
        },
    };

    manager
        .apply_remote_prepare_rejection(peer_id, rejection.clone())
        .await
        .expect("apply remote prepare rejection");

    let feedback = manager.local_state.remote_prepare_feedback.snapshot();
    let peer_feedback = feedback
        .get(&peer_id)
        .expect("peer feedback after rejection");
    assert_eq!(peer_feedback.consecutive_failures, 1);

    let digest = manager
        .core
        .scheduler
        .scheduler_digests()
        .expect("load scheduler digests")
        .into_iter()
        .find(|digest| digest.node_id == peer_id)
        .expect("rejection digest cached locally");
    assert_eq!(digest, rejection.digest);
}

#[tokio::test]
async fn local_volume_wait_for_first_consumer_binds_on_first_start() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let volume = create_managed_local_volume(
        &manager,
        "local-data",
        VolumeBindingMode::WaitForFirstConsumer,
        None,
        None,
    )
    .await;

    let mut started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(
            &volume,
            "/var/lib/data",
        )])
        .await
        .expect("start volume-backed task");
    let spec = started.pop().expect("started task");

    let bound = manager
        .volumes
        .volume_registry
        .get_spec(volume.id)
        .expect("load bound volume")
        .expect("volume should exist");
    assert_eq!(bound.bound_node_id, Some(manager.local_node_id));
    assert_eq!(
        bound.bound_node_name.as_deref(),
        Some(manager.local_node_name.as_str())
    );
    assert!(
        bound.binding_operation_id.is_some(),
        "first-consumer binding should save its retry ID"
    );
    assert_eq!(bound.binding_revision, 1);
    assert!(
        !bound.is_delete_marker(),
        "volume should remain live after durable binding"
    );

    let node_state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("load local volume node state")
        .expect("node-local volume state should exist");
    let expected_path = managed_volume_data_path(&manager.volumes.local_volume_root, volume.id);
    assert_eq!(
        node_state.local_path.as_deref(),
        Some(expected_path.to_string_lossy().as_ref())
    );
    assert_eq!(node_state.published_task_ids, vec![spec.id]);
    assert!(
        matches!(node_state.state, VolumeNodeState::Published),
        "volume node state should be published while the task is running, got {:?}",
        node_state.state
    );
    assert!(
        expected_path.is_dir(),
        "managed local volume path should exist at {}",
        expected_path.display()
    );

    let volume_mounts = mock_cm.volume_mounts.lock().await.clone();
    assert_eq!(volume_mounts.len(), 1, "expected one container create call");
    assert_eq!(volume_mounts[0].len(), 1);
    assert_eq!(
        volume_mounts[0][0].source,
        crate::runtime::records::RuntimeAttachmentSource::HostPath(expected_path)
    );
    assert_eq!(volume_mounts[0][0].target, PathBuf::from("/var/lib/data"));
    assert!(!volume_mounts[0][0].read_only);
}

#[tokio::test]
async fn one_workload_binding_uses_one_id_for_all_new_volumes() {
    let (manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");
    let first = create_managed_local_volume(
        &manager,
        "first-data",
        VolumeBindingMode::WaitForFirstConsumer,
        None,
        None,
    )
    .await;
    let second = create_managed_local_volume(
        &manager,
        "second-data",
        VolumeBindingMode::WaitForFirstConsumer,
        None,
        None,
    )
    .await;
    let mut request = standalone_volume_task_request(&first, "/first");
    request
        .execution
        .volumes
        .push(crate::task::types::TaskVolumeMount {
            volume_id: second.id,
            volume_name: second.name.clone(),
            target: "/second".to_string(),
            read_only: false,
        });

    manager
        .start_workloads_batch(vec![request])
        .await
        .expect("start task with two new volumes");

    let first = manager
        .volumes
        .volume_registry
        .get_spec(first.id)
        .expect("read first volume")
        .expect("first volume exists");
    let second = manager
        .volumes
        .volume_registry
        .get_spec(second.id)
        .expect("read second volume")
        .expect("second volume exists");
    assert!(first.binding_operation_id.is_some());
    assert_eq!(first.binding_operation_id, second.binding_operation_id);
    assert_eq!(first.binding_revision, 1);
    assert_eq!(second.binding_revision, 1);
    assert_eq!(first.bound_node_id, second.bound_node_id);
}

#[tokio::test]
async fn drained_replicated_binding_moves_to_an_active_copy_before_reservation() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let volume = create_ready_replicated_volume(&manager, "replicated-rebind").await;
    set_local_drain_requested(&manager, true, None).await;
    let group = manager
        .volumes
        .volume_registry
        .get_group_status(volume.id)
        .expect("read replicated group")
        .expect("replicated group exists");
    let next_node = group
        .copy_node_ids
        .iter()
        .copied()
        .find(|node_id| *node_id != manager.local_node_id)
        .expect("replicated group has a remote active copy");
    let task_id = Uuid::new_v4();
    let mount = crate::workload::model::WorkloadVolumeMount {
        volume_id: volume.id,
        volume_name: volume.name.clone(),
        target: "/data".to_string(),
        read_only: false,
    };
    let intent = StartIntent {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        index: 0,
        id: task_id,
        name: "rebound-consumer".to_string(),
        image: "img".to_string(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        required_runtime_features: Vec::new(),
        preassigned_slots: Vec::new(),
        restart_policy: None,
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: vec![mount.clone()],
        networks: Vec::new(),
        ports: Vec::new(),
        placement: Default::default(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
        allowed_volume_nodes: None,
    };
    let assignment = Assignment {
        local_version: 0,
        local: Vec::new(),
        remote: vec![RemoteStartPlan {
            resolved_execution: None,
            sandbox_policy: None,
            execution_assignment: None,
            index: 0,
            id: task_id,
            name: "rebound-consumer".to_string(),
            image: "img".to_string(),
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: crate::workload::model::IsolationMode::Standard,
            isolation_profile: None,
            command: Vec::new(),
            tty: false,
            cpu_millis: 100,
            memory_bytes: 64 * 1_024 * 1_024,
            gpu: Default::default(),
            peer_id: next_node,
            restart_policy: None,
            termination_grace_period_secs: None,
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: None,
            secret_files: Vec::new(),
            volumes: vec![mount],
            networks: Vec::new(),
            ports: Vec::new(),
            owner: None,
            dependency_requirements: Vec::new(),
        }],
    };

    assert!(
        manager
            .bind_assignment_volumes(&assignment, &[intent])
            .await
            .expect("move stale replicated binding")
    );
    let moved = manager
        .volumes
        .volume_registry
        .get_spec(volume.id)
        .expect("read moved volume")
        .expect("moved volume exists");
    assert_eq!(moved.bound_node_id, Some(next_node));
    assert_eq!(moved.binding_revision, volume.binding_revision + 1);
}

#[tokio::test]
async fn replicated_volume_detaches_after_its_last_local_task() {
    let (mut manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let mount_root = tempdir().expect("create replicated mount path");
    let runtime = Arc::new(FakeReplicatedVolumeAccess {
        ready: AtomicBool::new(true),
        mount_path: mount_root.path().to_path_buf(),
        ..Default::default()
    });
    let runtime_access: Arc<dyn super::volumes::ReplicatedVolumeAccess> = runtime.clone();
    manager.volumes.replicated = Some(Arc::downgrade(&runtime_access));
    let volume = create_ready_replicated_volume(&manager, "replicated-data").await;
    let initial_state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read initial replicated node state")
        .expect("initial replicated node state exists");
    manager
        .volumes
        .volume_registry
        .remove_node_state(initial_state.id)
        .await
        .expect("remove node state to model first mount before observation publication");
    let mounts = vec![crate::task::types::TaskVolumeMount {
        volume_id: volume.id,
        volume_name: volume.name.clone(),
        target: "/data".to_string(),
        read_only: false,
    }];

    let first_task = Uuid::new_v4();
    let second_task = Uuid::new_v4();
    let resolved = manager
        .resolve_runtime_volume_mounts(first_task, &mounts)
        .await
        .expect("resolve replicated mount");
    assert_eq!(resolved.len(), 1);
    assert_eq!(resolved[0].id, volume.id);
    assert_eq!(
        resolved[0].source,
        crate::runtime::records::RuntimeAttachmentSource::HostPath(mount_root.path().into())
    );
    assert_eq!(resolved[0].target, PathBuf::from("/data"));
    assert!(!resolved[0].read_only);
    let readiness_checks = runtime.ready_calls.load(Ordering::Acquire);
    runtime.ready.store(false, Ordering::Release);
    manager
        .ensure_task_volumes_accessible(&mounts)
        .await
        .expect("local mount inventory must survive a missing public observation");
    assert_eq!(
        runtime.ready_calls.load(Ordering::Acquire),
        readiness_checks,
        "a mounted task must not reactivate Raft when public state is missing"
    );

    let (first_publish, second_publish) = tokio::join!(
        manager.publish_task_volume_mounts_for_task(first_task, &mounts),
        manager.publish_task_volume_mounts_for_task(second_task, &mounts),
    );
    first_publish.expect("publish first task");
    second_publish.expect("publish second task");
    let published = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read published replicated node state")
        .expect("published replicated node state exists");
    assert_eq!(
        published.published_task_ids,
        vec![first_task.min(second_task), first_task.max(second_task)]
    );
    assert_eq!(
        runtime.mount_calls.load(Ordering::Acquire),
        1,
        "an existing shared mount should be reused"
    );
    manager
        .publish_task_volume_mounts_for_task(first_task, &mounts)
        .await
        .expect("repeat existing task publication");
    assert_eq!(
        runtime.mount_calls.load(Ordering::Acquire),
        1,
        "repeated publication should not remount the volume"
    );
    let readiness_checks = runtime.ready_calls.load(Ordering::Acquire);
    manager
        .ensure_task_volumes_accessible(&mounts)
        .await
        .expect("a serving published mount must not reactivate Raft");
    assert_eq!(
        runtime.ready_calls.load(Ordering::Acquire),
        readiness_checks,
        "running-task inventory must use local serving facts instead of Raft readiness"
    );
    runtime.mounted.store(false, Ordering::Release);
    let error = manager
        .ensure_task_volumes_accessible(&mounts)
        .await
        .expect_err("stale public publication must not hide a missing kernel mount");
    assert!(
        is_volume_access_error(&error),
        "a lost replicated mount must remain a retryable workload condition: {error:#}"
    );
    runtime.mounted.store(true, Ordering::Release);
    manager
        .unpublish_task_volume_mounts_for_task(Uuid::new_v4(), &mounts)
        .await
        .expect("ignore a task that never used this mount");
    assert_eq!(runtime.unmount_calls.load(Ordering::Acquire), 0);
    manager
        .unpublish_task_volume_mounts_for_task(first_task, &mounts)
        .await
        .expect("remove first task");
    assert_eq!(runtime.unmount_calls.load(Ordering::Acquire), 0);

    manager
        .unpublish_task_volume_mounts_for_task(second_task, &mounts)
        .await
        .expect("remove last task");
    assert_eq!(runtime.unmount_calls.load(Ordering::Acquire), 1);
    let state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read replicated node state")
        .expect("replicated node state exists");
    assert!(state.published_task_ids.is_empty());
    assert_eq!(state.state, VolumeNodeState::Ready);
    assert!(state.local_path.is_none());
    let group = manager
        .volumes
        .volume_registry
        .get_group_status(volume.id)
        .expect("read replicated group status")
        .expect("replicated group status exists");
    assert_eq!(group.status, VolumeStatus::Ready);
    assert_eq!(group.attached_node_id, None);
}

#[tokio::test]
async fn late_task_detach_does_not_replace_retention_status() {
    let (mut manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let mount_root = tempdir().expect("create retained mount path");
    let runtime = Arc::new(FakeReplicatedVolumeAccess {
        ready: AtomicBool::new(true),
        mount_path: mount_root.path().to_path_buf(),
        ..Default::default()
    });
    let runtime_access: Arc<dyn super::volumes::ReplicatedVolumeAccess> = runtime.clone();
    manager.volumes.replicated = Some(Arc::downgrade(&runtime_access));
    let volume = create_ready_replicated_volume(&manager, "retaining-data").await;
    let mounts = vec![crate::task::types::TaskVolumeMount {
        volume_id: volume.id,
        volume_name: volume.name.clone(),
        target: "/data".to_string(),
        read_only: false,
    }];
    let task_id = Uuid::new_v4();
    manager
        .publish_task_volume_mounts_for_task(task_id, &mounts)
        .await
        .expect("publish retained test mount");

    let mut retaining = manager
        .volumes
        .volume_registry
        .get_spec(volume.id)
        .expect("read volume before retention")
        .expect("volume before retention");
    retaining.request_retained().expect("request retention");
    manager
        .volumes
        .volume_registry
        .upsert_spec(retaining.clone())
        .await
        .expect("save retention request");
    let mut retained_group = manager
        .volumes
        .volume_registry
        .get_group_status(volume.id)
        .expect("read group before retention")
        .expect("group before retention");
    retained_group.status = VolumeStatus::Retained;
    retained_group.updated_at = Utc::now().to_rfc3339();
    manager
        .volumes
        .volume_registry
        .upsert_group_status(retained_group)
        .await
        .expect("save retained group status");

    manager
        .unpublish_task_volume_mounts_for_task(task_id, &mounts)
        .await
        .expect("finish late task detach");

    assert!(
        manager
            .volumes
            .volume_registry
            .get_spec(volume.id)
            .expect("read volume after late detach")
            .is_some_and(|spec| spec.is_retaining())
    );
    assert!(
        manager
            .volumes
            .volume_registry
            .get_group_status(volume.id)
            .expect("read group after late detach")
            .is_some_and(|group| group.status == VolumeStatus::Retained)
    );
    assert_eq!(runtime.unmount_calls.load(Ordering::Acquire), 1);
}

/// Builds a manager with ready replicated storage for daemon shutdown tests.
async fn setup_replicated_shutdown_test(
    slot_count: u64,
    volume_name: &str,
) -> (
    WorkloadManager,
    Arc<MockRuntimeBackend>,
    Arc<FakeReplicatedVolumeAccess>,
    tempfile::TempDir,
    VolumeSpecValue,
) {
    let (mut manager, scheduler, mock_runtime, _network_registry) = setup_manager().await;
    let slots: Vec<_> = (1..=slot_count)
        .map(|slot_id| SlotSpec::new(slot_id, SlotCapacity::new(500, 128 * 1_024 * 1_024)))
        .collect();
    scheduler.init_slots(slots).await.expect("init slots");
    set_local_drain_requested(&manager, false, None).await;
    manager
        .core
        .registry
        .upsert_self_replicated_volumes(ReplicatedVolumeSupport {
            address: "127.0.0.1:7578".to_string(),
            format_version: REPLICATED_VOLUME_FORMAT_VERSION,
            accepts_replicas: true,
            available_bytes: u64::MAX,
            updated_at_unix_ms: 1,
            publication_generation: 1,
        })
        .await
        .expect("publish replicated-volume support");

    let mount_root = tempdir().expect("create replicated mount path");
    let replicated = Arc::new(FakeReplicatedVolumeAccess {
        ready: AtomicBool::new(true),
        mount_path: mount_root.path().to_path_buf(),
        ..Default::default()
    });
    let replicated_access: Arc<dyn super::volumes::ReplicatedVolumeAccess> = replicated.clone();
    manager.volumes.replicated = Some(Arc::downgrade(&replicated_access));
    let volume = create_ready_replicated_volume(&manager, volume_name).await;

    (manager, mock_runtime, replicated, mount_root, volume)
}

/// A capacity update saved while mount or unmount is waiting must survive the workload
/// manager's final write of the mount path and task list.
#[tokio::test]
async fn replicated_volume_publication_preserves_capacity_during_mount_and_unmount() {
    let (manager, _runtime, replicated, mount_root, volume) =
        setup_replicated_shutdown_test(1, "concurrent-capacity-report").await;
    let registry = &manager.volumes.volume_registry;
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *replicated.lifecycle_barrier.lock() = Some(barrier.clone());
    let task_id = Uuid::new_v4();
    let capacity = volume.initial_capacity_bytes;
    let mounts = vec![crate::workload::model::WorkloadVolumeMount {
        volume_id: volume.id,
        volume_name: volume.name.clone(),
        target: "/data".to_string(),
        read_only: false,
    }];

    for published in [true, false] {
        let publication = async {
            if published {
                manager
                    .publish_task_volume_mounts_for_task(task_id, &mounts)
                    .await
            } else {
                manager
                    .unpublish_task_volume_mounts_for_task(task_id, &mounts)
                    .await
            }
        };
        let observation = async {
            barrier.wait().await;
            let mut state = registry
                .get_node_state(volume.id, manager.local_node_id)
                .unwrap()
                .unwrap();
            state.served_capacity_bytes = capacity;
            state.device_capacity_bytes = published.then_some(capacity.unwrap());
            state.updated_at = Utc::now().to_rfc3339();
            registry.upsert_node_state(state.clone()).await.unwrap();
            barrier.wait().await;
            state
        };
        let (publication, observation) =
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                tokio::join!(publication, observation)
            })
            .await
            .expect("mount publication and capacity observation complete");
        publication.expect("publish mount ownership");

        let state = registry
            .get_node_state(volume.id, manager.local_node_id)
            .unwrap()
            .unwrap();
        assert_eq!(
            state.served_capacity_bytes,
            observation.served_capacity_bytes
        );
        assert_eq!(
            state.device_capacity_bytes,
            observation.device_capacity_bytes
        );
        assert_eq!(
            state.published_task_ids,
            if published { vec![task_id] } else { Vec::new() },
        );
        assert_eq!(
            state.local_path,
            published.then(|| mount_root.path().to_string_lossy().to_string()),
        );
        assert_eq!(
            state.state,
            if published {
                VolumeNodeState::Published
            } else {
                VolumeNodeState::Ready
            },
        );
    }
}

/// A running container must be killed before a failed replicated mount can expose its bare path.
#[tokio::test]
async fn inventory_volume_loss_force_removes_runtime_before_unpublishing_mount() {
    let (manager, mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "failed-inventory-mount").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");
    mock_runtime.listed.lock().await.push(running_runtime_info(
        "container-0",
        &format!("mantissa-{}", task.id),
        "img",
    ));

    replicated.mounted.store(false, Ordering::Release);
    replicated.fail_mount.store(true, Ordering::Release);
    manager
        .reconcile_local_runtime_inventory()
        .await
        .expect("reconcile failed replicated mount");

    assert!(
        mock_runtime.stopped.lock().await.is_empty(),
        "volume loss must not wait for a graceful stop timeout"
    );
    assert_eq!(
        mock_runtime.remove_calls.lock().await.as_slice(),
        &[("container-0".to_string(), true, true)],
        "the runtime must be force-removed before the failed mount is unpublished"
    );
    assert_eq!(replicated.unmount_calls.load(Ordering::Acquire), 1);
    let blocked = manager
        .load_spec(task.id)
        .await
        .expect("load volume-unavailable task");
    assert!(matches!(blocked.state, WorkloadPhase::VolumeUnavailable));
}

#[tokio::test]
async fn daemon_shutdown_quiesces_tasks_and_preserves_durable_demand() {
    let (manager, mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-replicated-data").await;

    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");
    let instance = "container-0".to_string();
    assert_eq!(replicated.mount_calls.load(Ordering::Acquire), 1);

    manager.begin_shutdown().await;
    let report = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect("quiesce replicated-volume tasks");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.quiesced, 1);
    assert!(report.quiescence_errors.is_empty());
    assert_eq!(
        mock_runtime.stopped.lock().await.as_slice(),
        &[instance],
        "the runtime must stop before its block device is released"
    );
    assert_eq!(replicated.unmount_calls.load(Ordering::Acquire), 1);
    let preserved = manager
        .load_spec(task.id)
        .await
        .expect("daemon shutdown must preserve workload demand");
    assert_eq!(preserved.state, task.state);
    assert_eq!(preserved.task_epoch, task.task_epoch);
    assert_eq!(preserved.phase_version, task.phase_version);
    assert_eq!(preserved.slot_ids, task.slot_ids);
    let scheduler = manager
        .core
        .scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("read scheduler after quiescence");
    let reserved = scheduler
        .slots
        .iter()
        .find(|slot| Some(slot.slot_id) == task.slot_id)
        .expect("preserved task slot");
    assert!(matches!(
        reserved.state,
        SlotState::Reserved(ref reservation) if reservation.task_id == Some(task.id)
    ));

    manager
        .reconcile_local_tasks()
        .await
        .expect("shutdown reconcile is inert");
    assert_eq!(mock_runtime.created.lock().await.len(), 1);
    assert_eq!(
        manager
            .load_spec(task.id)
            .await
            .expect("preserved task")
            .state,
        task.state
    );

    while let Ok(message) = manager.core.rx.try_recv() {
        assert!(
            !matches!(
            message,
            Message::Workload {
                event: WorkloadEvent::Remove { id, .. },
                ..
            } if id == task.id
            ),
            "daemon quiescence must not publish workload removal"
        );
    }
    manager
        .flush_workload_updates_for_shutdown()
        .await
        .expect("flush buffered workload updates");
    while let Ok(message) = manager.core.rx.try_recv() {
        assert!(
            !matches!(
                message,
                Message::Workload {
                event: WorkloadEvent::Remove { id, .. },
                ..
                } if id == task.id
            ),
            "dirty workload flush must not synthesize task removal"
        );
    }
}

#[tokio::test]
async fn daemon_shutdown_retries_detach_with_unchanged_task_demand() {
    let (manager, _mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-retry-detach-data").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");
    replicated.fail_unmount.store(true, Ordering::Release);

    manager.begin_shutdown().await;
    let error = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect_err("failed detach must keep shutdown incomplete");
    assert!(
        error.to_string().contains("test unmount failure"),
        "detach failure should remain visible: {error:#}"
    );
    let preserved = manager
        .load_spec(task.id)
        .await
        .expect("failed detach must retain its task demand");
    assert_eq!(preserved.state, task.state);
    assert_eq!(preserved.slot_ids, task.slot_ids);
    assert_eq!(preserved.phase_version, task.phase_version);
    let published = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read published node state")
        .expect("published node state exists");
    assert_eq!(published.published_task_ids, vec![task.id]);

    replicated.fail_unmount.store(false, Ordering::Release);
    let report = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect("retry detach after transient failure");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.quiesced, 1);
    let preserved = manager
        .load_spec(task.id)
        .await
        .expect("successful detach must preserve task demand");
    assert_eq!(preserved.state, task.state);
    assert_eq!(preserved.slot_ids, task.slot_ids);
    let detached = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read detached node state")
        .expect("detached node state exists");
    assert!(detached.published_task_ids.is_empty());
    assert!(!replicated.mounted.load(Ordering::Acquire));
}

#[tokio::test]
async fn stale_replicated_publication_converges_after_task_metadata_is_gone() {
    let (manager, mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-stale-publication-data").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");

    manager
        .remove_spec_through_epoch(task.id, task.task_epoch)
        .await
        .expect("remove task metadata before its detach observation");
    manager
        .local_state
        .local_instances
        .lock()
        .await
        .remove(&task.id);
    mock_runtime.inspect.lock().await.clear();

    let errors = manager
        .reconcile_stale_replicated_volume_publications()
        .await;
    assert!(
        errors.is_empty(),
        "stale publication cleanup failed: {errors:?}"
    );
    let detached = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read reconciled node state")
        .expect("reconciled node state exists");
    assert!(detached.published_task_ids.is_empty());
    assert!(!replicated.mounted.load(Ordering::Acquire));
    assert_eq!(replicated.unmount_calls.load(Ordering::Acquire), 1);
}

/// Verify that cleanup waits quietly for a guest to finish flushing its drive
/// and that shutdown keeps storage available until the guest releases it.
#[tokio::test]
async fn stale_publication_waits_for_guest_drive_release() -> Result<()> {
    let (manager, _runtime, storage, _root, volume) =
        setup_replicated_shutdown_test(1, "guest-drive").await;
    let guest = SavedGuestVolume {
        workload_id: Uuid::new_v4(),
        launch_id: Uuid::new_v4(),
        device_number: 1,
    };
    *storage.guest.lock() = Some(guest);

    let registry = &manager.volumes.volume_registry;
    let node_state = || {
        registry
            .get_node_state(volume.id, manager.local_node_id)
            .expect("read local volume state")
            .expect("local volume state")
    };
    registry
        .update_node_state(node_state(), |state| {
            state.state = VolumeNodeState::Published;
            state.published_task_ids = vec![guest.workload_id];
        })
        .await?;

    let errors = manager
        .reconcile_stale_replicated_volume_publications()
        .await;

    assert!(
        errors.is_empty(),
        "cleanup reported a guest in use: {errors:?}"
    );
    assert_eq!(storage.unmount_calls.load(Ordering::Acquire), 0);
    assert_eq!(node_state().published_task_ids, vec![guest.workload_id]);

    manager.begin_shutdown().await;
    let error = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect_err("storage must stay available until the guest releases its drive");

    assert!(
        error.to_string().contains("still owns the drive"),
        "{error}"
    );
    assert_eq!(storage.unmount_calls.load(Ordering::Acquire), 0);

    *storage.guest.lock() = None;
    manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await?;

    assert_eq!(storage.unmount_calls.load(Ordering::Acquire), 1);
    assert!(node_state().published_task_ids.is_empty());

    Ok(())
}

#[tokio::test]
async fn stale_publication_waits_for_an_orphan_container_using_its_mount() {
    let (manager, mock_runtime, replicated, mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-orphan-publication-data").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");
    manager
        .remove_spec_through_epoch(task.id, task.task_epoch)
        .await
        .expect("remove task metadata before detach");
    manager
        .local_state
        .local_instances
        .lock()
        .await
        .remove(&task.id);
    mock_runtime.inspect.lock().await.clear();
    mock_runtime.listed.lock().await.push(RuntimeInfo {
        id: "orphan-volume-user".to_string(),
        name: "orphan-volume-user".to_string(),
        image: "test".to_string(),
        status: "running".to_string(),
        state: RuntimeStateInfo {
            running: Some(true),
            ..Default::default()
        },
        mounts: vec![RuntimeMount {
            source: mount_root.path().display().to_string(),
            destination: "/data".to_string(),
        }],
        ..Default::default()
    });

    let errors = manager
        .reconcile_stale_replicated_volume_publications()
        .await;
    assert!(errors.is_empty());
    assert_eq!(replicated.unmount_calls.load(Ordering::Acquire), 0);
    let published = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read protected publication")
        .expect("protected publication exists");
    assert_eq!(published.published_task_ids, vec![task.id]);

    mock_runtime.listed.lock().await.clear();
    let errors = manager
        .reconcile_stale_replicated_volume_publications()
        .await;
    assert!(errors.is_empty());
    assert_eq!(replicated.unmount_calls.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn workload_shutdown_rejects_new_starts_but_keeps_detach_available() {
    let (manager, mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-admission-data").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start existing replicated-volume task");

    manager.begin_shutdown().await;
    let error = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/other")])
        .await
        .expect_err("shutdown must reject new workload admission");
    assert!(
        error
            .to_string()
            .contains("workload manager is shutting down")
    );
    assert_eq!(mock_runtime.created.lock().await.len(), 1);

    let report = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect("existing task detach must remain available during shutdown");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.quiesced, 1);
    assert!(manager.load_spec(started[0].id).await.is_ok());
    assert!(!replicated.mounted.load(Ordering::Acquire));
}

#[tokio::test]
async fn daemon_shutdown_attempts_every_task_and_blocks_on_running_container() {
    let (manager, mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(2, "shutdown-stop-failure-data").await;
    let started = manager
        .start_workloads_batch(vec![
            standalone_volume_task_request(&volume, "/data"),
            standalone_volume_task_request(&volume, "/data"),
        ])
        .await
        .expect("start replicated-volume tasks");
    assert_eq!(started.len(), 2);
    mock_runtime
        .stop_errors
        .lock()
        .await
        .insert("container-0".to_string(), "test stop failure".to_string());
    mock_runtime.listed.lock().await.push(running_runtime_info(
        "container-0",
        &format!("mantissa-{}", started[0].id),
        "test",
    ));

    manager.begin_shutdown().await;
    let error = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect_err("one running container must keep storage alive");
    let mut attempted = mock_runtime.stopped.lock().await.clone();
    attempted.sort();
    assert_eq!(
        attempted,
        ["container-0".to_string(), "container-1".to_string()],
        "a failed stop must not skip the remaining task"
    );
    assert!(
        error.to_string().contains("test stop failure"),
        "all stop failures should be reported: {error:#}"
    );
    assert_eq!(
        replicated.unmount_calls.load(Ordering::Acquire),
        0,
        "storage must remain mounted while one task is still running"
    );

    mock_runtime.listed.lock().await.clear();
    let report = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect("retry replicated-volume task quiescence");
    assert_eq!(report.attempted, 2);
    assert_eq!(report.quiesced, 2);
    assert!(report.quiescence_errors.is_empty());
    for task in &started {
        assert!(manager.load_spec(task.id).await.is_ok());
    }
}

#[tokio::test]
async fn daemon_shutdown_reports_cleanup_error_after_container_stops() {
    let (manager, mock_runtime, _replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-cleanup-error-data").await;
    let started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let task = started.first().expect("started task");
    mock_runtime
        .stop_errors
        .lock()
        .await
        .insert("container-0".to_string(), "test cleanup error".to_string());
    mock_runtime
        .listed
        .lock()
        .await
        .push(runtime_info_with_state(
            "container-0",
            &format!("mantissa-{}", task.id),
            "test",
            "Exited",
            "exited",
            false,
            0,
            Some(0),
            None,
        ));

    manager.begin_shutdown().await;
    let report = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect("a stopped container must not block storage shutdown");
    assert_eq!(report.attempted, 1);
    assert_eq!(report.quiesced, 0);
    assert_eq!(report.quiescence_errors.len(), 1);
    assert!(report.quiescence_errors[0].contains("test cleanup error"));
    assert!(manager.load_spec(task.id).await.is_ok());
}

#[tokio::test]
async fn daemon_shutdown_finds_untracked_container_using_replicated_mount() {
    let (manager, mock_runtime, _replicated, mount_root, volume) =
        setup_replicated_shutdown_test(1, "shutdown-orphan-data").await;
    manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/data")])
        .await
        .expect("start replicated-volume task");
    let public_node_state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read public volume node state")
        .expect("public volume node state must exist");
    manager
        .volumes
        .volume_registry
        .remove_node_state(public_node_state.id)
        .await
        .expect("remove stale public mount status");

    let orphan = RuntimeInfo {
        id: "orphan-container".to_string(),
        name: "orphan-container".to_string(),
        image: "test".to_string(),
        status: "running".to_string(),
        state: RuntimeStateInfo {
            raw_status: Some("running".to_string()),
            running: Some(true),
            ..Default::default()
        },
        mounts: vec![RuntimeMount {
            source: mount_root.path().display().to_string(),
            destination: "/data".to_string(),
        }],
        ..Default::default()
    };
    mock_runtime.listed.lock().await.push(orphan);

    manager.begin_shutdown().await;
    let error = manager
        .quiesce_replicated_volume_tasks_for_shutdown()
        .await
        .expect_err("the untracked mount user must keep storage alive");
    assert!(
        error.to_string().contains("orphan-container"),
        "the remaining mount user should be named: {error:#}"
    );
}

#[tokio::test]
async fn replicated_mount_failure_returns_one_blocked_task_and_keeps_its_slots_for_retry() {
    let (mut manager, scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let slot = SlotSpec::new(1, SlotCapacity::new(500, 128 * 1_024 * 1_024));
    let slot_id = slot.slot_id;
    scheduler.init_slots(vec![slot]).await.expect("init slots");
    set_local_drain_requested(&manager, false, None).await;
    manager
        .core
        .registry
        .upsert_self_replicated_volumes(ReplicatedVolumeSupport {
            address: "127.0.0.1:7578".to_string(),
            format_version: REPLICATED_VOLUME_FORMAT_VERSION,
            accepts_replicas: true,
            available_bytes: u64::MAX,
            updated_at_unix_ms: 1,
            publication_generation: 1,
        })
        .await
        .expect("publish replicated-volume support");

    let mount_root = tempdir().expect("create replicated mount path");
    let runtime = Arc::new(FakeReplicatedVolumeAccess {
        ready: AtomicBool::new(true),
        fail_mount: AtomicBool::new(true),
        mount_path: mount_root.path().to_path_buf(),
        ..Default::default()
    });
    let runtime_access: Arc<dyn super::volumes::ReplicatedVolumeAccess> = runtime.clone();
    manager.volumes.replicated = Some(Arc::downgrade(&runtime_access));
    let volume = create_ready_replicated_volume(&manager, "blocked-replicated-data").await;
    let task_id = Uuid::new_v4();
    let mut request = standalone_volume_task_request(&volume, "/data");
    request.id = Some(task_id);

    let started = manager
        .start_workloads_batch(vec![request])
        .await
        .expect("retryable volume demand should be accepted");
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].id, task_id);
    assert_eq!(started[0].state, WorkloadPhase::VolumeUnavailable);
    assert!(
        started[0]
            .phase_reason
            .as_deref()
            .is_some_and(|reason| reason.contains("replicated volume")),
        "blocked result should explain its retryable volume failure: {:?}",
        started[0].phase_reason
    );

    let task_rows = manager
        .load_workload_value_index()
        .await
        .expect("load blocked task rows");
    assert_eq!(task_rows.len(), 1, "one blocked task should remain");
    assert!(task_rows.contains_key(&task_id));
    let blocked = manager.load_spec(task_id).await.expect("load blocked task");
    assert_eq!(blocked.state, WorkloadPhase::VolumeUnavailable);
    assert_eq!(blocked.slot_ids, vec![slot_id]);
    let snapshot = scheduler
        .snapshot()
        .await
        .unwrap()
        .expect("scheduler snapshot");
    let saved_slot = snapshot
        .slots
        .iter()
        .find(|saved| saved.slot_id == slot_id)
        .expect("saved slot");
    assert!(matches!(
        &saved_slot.state,
        SlotState::Reserved(reservation)
            if reservation.owner == manager.local_node_id
                && reservation.task_id == Some(task_id)
    ));
    let node_state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read replicated node state")
        .expect("replicated node state exists");
    assert!(node_state.published_task_ids.is_empty());
    assert_eq!(runtime.mount_calls.load(Ordering::Acquire), 1);
    assert_eq!(runtime.unmount_calls.load(Ordering::Acquire), 1);

    runtime.fail_mount.store(false, Ordering::Release);
    manager
        .reconcile_local_task(blocked)
        .await
        .expect("retry blocked task");
    let running = manager.load_spec(task_id).await.expect("load retried task");
    assert_eq!(running.state, WorkloadPhase::Running);
    assert_eq!(running.slot_ids, vec![slot_id]);
    let task_rows = manager
        .load_workload_value_index()
        .await
        .expect("load task rows");
    assert_eq!(task_rows.len(), 1);
    assert!(task_rows.contains_key(&task_id));
    assert_eq!(
        runtime.mount_calls.load(Ordering::Acquire),
        2,
        "the successful retry should reuse its first completed mount"
    );
}

#[tokio::test]
async fn periodic_reconcile_clears_failed_mount_publication_before_task_retry() {
    let (manager, _mock_runtime, replicated, _mount_root, volume) =
        setup_replicated_shutdown_test(1, "periodic-retry-publication-data").await;
    replicated.fail_mount.store(true, Ordering::Release);
    replicated.fail_unmount.store(true, Ordering::Release);
    let task_id = Uuid::new_v4();
    let mut request = standalone_volume_task_request(&volume, "/data");
    request.id = Some(task_id);

    manager
        .start_workloads_batch(vec![request])
        .await
        .expect("retryable task demand should survive failed mount cleanup");
    let blocked = manager.load_spec(task_id).await.expect("load blocked task");
    assert_eq!(blocked.state, WorkloadPhase::VolumeUnavailable);
    let published = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("read failed publication")
        .expect("failed publication exists");
    assert_eq!(published.published_task_ids, vec![task_id]);

    replicated.fail_mount.store(false, Ordering::Release);
    replicated.fail_unmount.store(false, Ordering::Release);
    let reconcile_manager = manager.clone();
    tokio::task::LocalSet::new()
        .run_until(async move {
            reconcile_manager
                .reconcile_local_tasks()
                .await
                .expect("run periodic workload reconciliation");
            // Runtime work may still be finishing on another thread. Wait for its result
            // instead of assuming a fixed number of executor yields is enough under load.
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if reconcile_manager
                        .load_spec(task_id)
                        .await
                        .is_ok_and(|spec| matches!(spec.state, WorkloadPhase::Running))
                    {
                        break;
                    }
                    tokio::task::yield_now().await;
                }
            })
            .await
            .expect("periodic reconciliation should finish launching the task");
        })
        .await;
    let running = manager.load_spec(task_id).await.expect("load retried task");
    assert_eq!(running.state, WorkloadPhase::Running);
    assert!(
        replicated.unmount_calls.load(Ordering::Acquire) >= 2,
        "periodic repair must retry the failed cleanup before remounting"
    );
    assert_eq!(replicated.mount_calls.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn volume_unavailable_task_without_slots_waits_for_rescheduling() {
    let (manager, _scheduler, mock_runtime, _network_registry) = setup_manager().await;
    let mut blocked = test_task_spec(&manager, "old-volume-blocked-task");
    blocked.state = WorkloadPhase::VolumeUnavailable;
    blocked.phase_reason = Some("old mount failure".to_string());
    blocked.slot_ids.clear();
    blocked.slot_id = None;
    manager
        .persist_spec(&blocked)
        .await
        .expect("persist blocked task");

    manager
        .reconcile_local_task(blocked.clone())
        .await
        .expect("leave task for rescheduling");

    let saved = manager
        .load_spec(blocked.id)
        .await
        .expect("load blocked task");
    assert_eq!(saved.state, WorkloadPhase::VolumeUnavailable);
    assert!(saved.slot_ids.is_empty());
    assert!(mock_runtime.created.lock().await.is_empty());
}

#[tokio::test]
async fn task_restart_preserves_local_volume_mount() {
    let (manager, scheduler, mock_cm, _network_registry) = setup_manager().await;

    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 128 * 1_024 * 1_024),
        )])
        .await
        .expect("init slots");

    let volume = create_managed_local_volume(
        &manager,
        "restart-data",
        VolumeBindingMode::WaitForFirstConsumer,
        None,
        None,
    )
    .await;

    let mut started = manager
        .start_workloads_batch(vec![standalone_volume_task_request(&volume, "/srv/data")])
        .await
        .expect("start initial volume-backed task");
    let spec = started.pop().expect("started task");

    let initial_mounts = mock_cm.volume_mounts.lock().await.clone();
    assert_eq!(
        initial_mounts.len(),
        1,
        "expected first launch to record mounts"
    );

    {
        let mut inspect = mock_cm.inspect.lock().await;
        inspect.clear();
    }

    manager
        .reconcile_local_task(spec.clone())
        .await
        .expect("reconcile should recreate the missing runtime");

    let volume_mounts = mock_cm.volume_mounts.lock().await.clone();
    assert_eq!(
        volume_mounts.len(),
        2,
        "expected the task runtime to relaunch"
    );
    assert_eq!(
        volume_mounts[0], volume_mounts[1],
        "restarted task should reuse the same local volume mount"
    );

    let node_state = manager
        .volumes
        .volume_registry
        .get_node_state(volume.id, manager.local_node_id)
        .expect("load volume node state after restart")
        .expect("volume node state should exist after restart");
    assert_eq!(
        node_state.local_path.as_deref(),
        Some(
            managed_volume_data_path(&manager.volumes.local_volume_root, volume.id)
                .to_string_lossy()
                .as_ref()
        )
    );
    assert_eq!(
        node_state.published_task_ids,
        vec![spec.id],
        "restart should preserve the same published task consumer"
    );
}

#[tokio::test]
async fn multi_volume_bound_node_conflict_rejected() {
    let (manager, _scheduler, _mock_cm, _network_registry) = setup_manager().await;
    let other_node = Uuid::new_v4();

    let left = create_managed_local_volume(
        &manager,
        "left-volume",
        VolumeBindingMode::Immediate,
        Some(manager.local_node_id),
        Some("local-node"),
    )
    .await;
    let right = create_managed_local_volume(
        &manager,
        "right-volume",
        VolumeBindingMode::Immediate,
        Some(other_node),
        Some("remote-node"),
    )
    .await;

    let err = manager
        .start_workloads_batch(vec![WorkloadStartRequest {
            name: "conflict".into(),
            execution: ResolvedExecutionSpec {
                cpu_millis: 100,
                volumes: vec![
                    crate::task::types::TaskVolumeMount {
                        volume_id: left.id,
                        volume_name: left.name.clone(),
                        target: "/left".into(),
                        read_only: false,
                    },
                    crate::task::types::TaskVolumeMount {
                        volume_id: right.id,
                        volume_name: right.name.clone(),
                        target: "/right".into(),
                        read_only: false,
                    },
                ],
                ..empty_resolved_execution("img")
            },
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: crate::workload::model::IsolationMode::Standard,
            isolation_profile: None,
            gpu_device_ids: Vec::new(),
            id: None,
            slot_ids: Vec::new(),
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
        }])
        .await
        .expect_err("scheduler should reject tasks whose mounted volumes disagree on locality");

    assert!(
        err.to_string()
            .contains("references volumes bound to different nodes"),
        "unexpected error text: {err:#}"
    );
}

/// Builds two reserved networks and a backend whose payload stays stopped during preparation.
async fn setup_staged_network_launch() -> (
    WorkloadManager,
    Arc<MockRuntimeBackend>,
    NetworkRegistry,
    Arc<RetryingAttachmentProvisioner>,
    WorkloadStartRequest,
) {
    let provisioner = Arc::new(RetryingAttachmentProvisioner::new(0));
    let (manager, scheduler, backend, registry) =
        setup_manager_with_forwarding(None, Some(provisioner.clone())).await;
    scheduler
        .init_slots(vec![SlotSpec::new(1, SlotCapacity::new(2_000, 1 << 30))])
        .await
        .unwrap();

    backend
        .hold_payload_until_start
        .store(true, Ordering::Release);

    let mut networks = Vec::new();

    for (name, cidr) in [("first", "10.92.0.0/24"), ("second", "10.93.0.0/24")] {
        let network = NetworkSpecValue::new(NetworkSpecDraft {
            name: name.to_string(),
            description: String::new(),
            driver: NetworkDriver::Vxlan,
            subnet_cidr: cidr.to_string(),
            vni: 0,
            mtu: 0,
            sealed: false,
            bpf_programs: Vec::new(),
        });
        registry.upsert_spec(network.clone()).await.unwrap();
        registry
            .upsert_peer_state(NetworkPeerStateValue::new(
                network.id,
                manager.local_node_id,
                "local-node",
                NetworkPeerState::Ready,
                None,
            ))
            .await
            .unwrap();
        backend.network_targets.lock().await.insert(
            network.id,
            RuntimeAttachmentTarget::TapDevice(crate::runtime::types::RuntimeTapTarget {
                launch_id: network.id,
                uid: 3000,
                egress: None,
                #[cfg(target_os = "linux")]
                firewalls: Arc::default(),
                provisioning: Arc::new(tokio::sync::Mutex::new(
                    crate::runtime::types::TapProvisioning::Create,
                )),
            }),
        );
        networks.push(network.id);
    }

    let request = WorkloadStartRequest {
        name: "staged-networks".to_string(),
        execution: ResolvedExecutionSpec {
            networks,
            ..empty_resolved_execution("staged-image")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node: None,
    };

    (manager, backend, registry, provisioner, request)
}

/// A prepared VM can expose different NICs while its payload and attachment publication wait.
#[tokio::test]
async fn runtime_network_configuration_precedes_payload_and_readiness() {
    let (manager, backend, registry, provisioner, request) = setup_staged_network_launch().await;
    let task_id = request.id.unwrap();
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    *backend.network_configuration_barrier.lock().await = Some(barrier.clone());
    let launch = manager.start_workloads_batch(vec![request]);
    let observation = async {
        tokio::time::timeout(Duration::from_secs(5), barrier.wait())
            .await
            .unwrap();

        assert_eq!(
            *backend.launch_stages.lock().await,
            ["create", "prepare", "configure"]
        );

        let create = backend.create_requests.lock().await[0].clone();

        assert_eq!(create.networks.len(), 2);
        assert_eq!(
            backend.network_configurations.lock().await[0],
            create.networks
        );
        assert!(
            backend
                .inspect
                .lock()
                .await
                .values()
                .all(|info| info.state.running == Some(false))
        );

        let attachments = registry.list_attachments_for_task(task_id).unwrap();

        assert_eq!(attachments.len(), 2);
        assert!(
            attachments
                .iter()
                .all(|attachment| attachment.state == NetworkAttachmentState::Configuring)
        );

        for network in &create.networks {
            let attachment = attachments
                .iter()
                .find(|attachment| attachment.id == network.attachment_id)
                .unwrap();

            assert_eq!(
                attachment.assigned_ip.as_deref(),
                Some(network.address.to_string().as_str())
            );
            assert_eq!(attachment.mac.as_deref(), Some(network.mac.as_str()));
        }

        let targets = provisioner.ensure_calls.lock().await.clone();
        let expected = backend.network_targets.lock().await;

        assert_eq!(targets.len(), 2);

        for network in &create.networks {
            let target = &expected[&network.network_id];
            assert!(
                targets.contains(target),
                "missing target for network {}",
                network.network_id
            );
        }

        barrier.wait().await;
    };

    let (workloads, ()) = tokio::join!(launch, observation);
    let workloads = workloads.unwrap();

    assert_eq!(workloads[0].state, WorkloadPhase::Running);

    let stages = backend.launch_stages.lock().await;
    let expected_stages = ["create", "prepare", "configure", "start"];

    assert!(
        stages.starts_with(&expected_stages),
        "startup stages must begin with {expected_stages:?}, received {stages:?}"
    );
    assert_eq!(stages.iter().filter(|stage| **stage == "start").count(), 1);

    assert!(
        registry
            .list_attachments_for_task(task_id)
            .unwrap()
            .iter()
            .all(|attachment| attachment.state == NetworkAttachmentState::Ready)
    );
}

/// A failed guest boot must preserve its cause and release reserved addresses before payload start.
#[tokio::test]
async fn runtime_network_configuration_failure_rolls_back_launch() {
    let (manager, backend, registry, provisioner, request) = setup_staged_network_launch().await;
    let task_id = request.id.unwrap();
    let failure = RuntimeError::StartupFailed(
        "Firecracker /boot-source: kernel cannot be opened".to_string(),
    );
    *backend.network_configuration_error.lock().await = Some(failure.clone());

    let error = manager
        .start_workloads_batch(vec![request])
        .await
        .expect_err("the VMM rejected the guest boot source");

    assert_eq!(error.downcast_ref::<RuntimeError>(), Some(&failure));
    assert_eq!(error.to_string(), failure.to_string());
    assert_eq!(
        *backend.launch_stages.lock().await,
        ["create", "prepare", "configure"]
    );
    assert_eq!(backend.stopped.lock().await.len(), 1);
    assert_eq!(backend.removed.lock().await.len(), 1);
    assert!(
        registry
            .list_attachments_for_task(task_id)
            .unwrap()
            .is_empty()
    );
    assert!(provisioner.attachments.lock().await.is_empty());
}

/// Keeps the boot fault in the task record after reconciliation rolls back the runtime.
#[tokio::test]
async fn reconcile_keeps_boot_failure_for_task_inspection() {
    let (manager, scheduler, backend, _registry) = setup_manager().await;
    let slot = SlotSpec::new(1, SlotCapacity::new(500, 128 << 20));
    scheduler.init_slots(vec![slot.clone()]).await.unwrap();

    let mut spec = test_task_spec(&manager, "rejected-boot-source");
    spec.slot_id = Some(slot.slot_id);
    spec.slot_ids = vec![slot.slot_id];
    manager.persist_spec(&spec).await.unwrap();

    let failure = RuntimeError::StartupFailed(
        "Firecracker /boot-source: kernel cannot be opened".to_string(),
    );
    *backend.network_configuration_error.lock().await = Some(failure.clone());

    let error = manager
        .reconcile_local_task(spec.clone())
        .await
        .expect_err("the VMM rejected the guest boot source");
    let failed = manager.load_spec(spec.id).await.unwrap();

    assert_eq!(error.downcast_ref::<RuntimeError>(), Some(&failure));
    assert_eq!(failed.state, WorkloadPhase::Failed);
    assert_eq!(failed.phase_reason, Some(failure.to_string()));
    assert!(failed.slot_ids.is_empty());
}

/// Preparation failure must release the address reservations that existed before creation.
#[tokio::test]
async fn runtime_preparation_failure_releases_network_reservations() {
    let (manager, backend, registry, provisioner, request) = setup_staged_network_launch().await;
    let task_id = request.id.unwrap();
    *backend.preparation_error.lock().await = Some(RuntimeError::OperationFailed(
        "runtime preparation rejected".to_string(),
    ));

    let result = manager.start_workloads_batch(vec![request]).await;

    assert!(result.is_err());
    assert_eq!(*backend.launch_stages.lock().await, ["create", "prepare"]);
    assert_eq!(backend.create_requests.lock().await[0].networks.len(), 2);
    assert!(
        registry
            .list_attachments_for_task(task_id)
            .unwrap()
            .is_empty()
    );
    assert!(provisioner.ensure_calls.lock().await.is_empty());
}
