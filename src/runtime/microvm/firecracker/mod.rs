use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Result, ensure};
use async_trait::async_trait;
use mantissa_guest::model::{Configuration, Identity, Phase, Status};
use parking_lot::RwLock;
use tokio::sync::{Mutex, Semaphore, watch};
use uuid::Uuid;

use crate::config::{MicrovmEgressConfig, MicrovmRuntimeConfig};
use crate::images::{BootCachePin, ImageService, PreparedBoot};
use crate::network::attachment::TapFirewallInventory;
use crate::runtime::records::{
    PreparedImage, RuntimeBlockVolume, RuntimeImage, RuntimeInstanceRecord,
};
use crate::runtime::registry_auth::RegistryAuth;
use crate::runtime::resources::RuntimeStorageReservation;
use crate::runtime::types::*;
use crate::store::local::runtime::RuntimeInstanceStore;
use crate::workload::model::{ExecutionPlatform, IsolationMode};

mod api;
mod attach;
mod configuration;
mod guest;
mod host;
mod interactive;
mod io;
mod lifecycle;
mod logs;
mod process;
mod reservation;
mod restart;
mod sandbox;
mod state;
mod vfio;
mod volumes;

#[cfg(all(test, feature = "firecracker-tests"))]
mod tests;

use guest::{Endpoint, Guests, Operation, Reply};
use host::{Paths, Tools};
use process::OwnedProcess;
use sandbox::SandboxSupport;
use state::{Stage, State};

const NETWORK_ATTACHMENTS: &str = "network-attachments";
const GPU: &str = "gpu";
const SECRET_FILES: &str = "secret-files";
const VOLUME_MOUNTS: &str = "mounts";
const SANDBOX_POLICY: &str = "sandbox-policy";

/// Jailer resources and durable ownership are shared across all runtime callers.
/// Dropping a handle closes host connections without terminating surviving VMs.
#[derive(Clone)]
pub struct FirecrackerRuntimeBackend {
    inner: Arc<Inner>,
}

struct Inner {
    config: MicrovmRuntimeConfig,
    gpu_addresses: Vec<String>,
    node_id: Uuid,
    host_boot_id: Uuid,
    tools: RwLock<Result<Arc<Tools>, String>>,
    images: Arc<ImageService>,
    store: RuntimeInstanceStore,
    tap_firewalls: Arc<TapFirewallInventory>,
    volumes: Option<Arc<crate::volumes::replicated::ReplicatedVolumeRuntime>>,
    catalog: RwLock<Catalog>,
    operations: Arc<Semaphore>,
    log_readers: Semaphore,
    log_capture: Arc<Semaphore>,
    logs: crate::store::local::runtime::logs::RuntimeLogStore,
    guests: Guests,
    ready: AtomicBool,
    sandbox: SandboxSupport,
    nvidia_sandbox: SandboxSupport,
    _lock: File,
}

impl Inner {
    /// Each selected kernel must independently demonstrate that it can
    /// enforce the sandbox policy for workloads that use it.
    fn sandbox_for(&self, gpu: bool) -> &SandboxSupport {
        if gpu {
            &self.nvidia_sandbox
        } else {
            &self.sandbox
        }
    }
}

#[derive(Default)]
struct Catalog {
    instances: BTreeMap<String, Arc<Mutex<Instance>>>,
    names: BTreeMap<String, String>,
    pending: BTreeMap<String, watch::Receiver<()>>,
    free_uids: BTreeSet<u32>,
    free_cids: BTreeSet<u32>,
    owners: BTreeSet<(Uuid, u64)>,
    slots: BTreeMap<u64, Uuid>,
    gpus: BTreeMap<String, Uuid>,
}

struct Instance {
    record: RuntimeInstanceRecord,
    state: State,
    paths: Paths,
    image: Option<Arc<PreparedImage>>,
    boot: Option<PreparedBoot>,
    recovered_boot: Option<BootCachePin>,
    configuration: Option<Configuration>,
    deadline: StartupDeadline,
    guest_unreachable_since: Option<tokio::time::Instant>,
    volume_requests: Vec<RuntimeBlockVolume>,
    tap_provisioning: Arc<Mutex<TapProvisioning>>,
    tap_firewalls: Arc<TapFirewallInventory>,
    removed: bool,
    _storage: RuntimeStorageReservation,
}

impl Instance {
    /// Grants the TAP only to this jail and permits creation before guest boot.
    fn tap_target(&self, network_id: Uuid) -> RuntimeTapTarget {
        RuntimeTapTarget {
            launch_id: self.record.launch_id,
            uid: self.state.uid,
            provisioning: Arc::clone(&self.tap_provisioning),
            firewalls: Arc::clone(&self.tap_firewalls),
            egress: self
                .state
                .egress
                .as_ref()
                .filter(|egress| egress.network_id == network_id)
                .cloned(),
        }
    }
}

impl FirecrackerRuntimeBackend {
    /// Uses the node's egress policy only when the workload declared its selected overlay.
    fn egress_for(&self, mut networks: impl Iterator<Item = Uuid>) -> Option<&MicrovmEgressConfig> {
        self.inner
            .config
            .egress
            .as_ref()
            .filter(|policy| networks.any(|network| network == policy.network_id))
    }

    /// Open the Firecracker runtime and recover surviving VMs. A node that
    /// previously ran VMs must be able to stop them even if the tools for
    /// launching new ones have been removed.
    pub async fn register(
        config: MicrovmRuntimeConfig,
        node_id: Uuid,
        store: RuntimeInstanceStore,
        images: Arc<ImageService>,
        volumes: Option<Arc<crate::volumes::replicated::ReplicatedVolumeRuntime>>,
        recover: bool,
    ) -> Result<Self> {
        ensure!(
            !node_id.is_nil(),
            "Firecracker requires a local node identity"
        );
        ensure!(
            config.uid_start > 0
                && (1..=65_536).contains(&config.max_instances)
                && config
                    .uid_start
                    .checked_add(config.max_instances)
                    .is_some_and(|end| end < u32::MAX)
                && config.max_parallel_starts > 0
                && config.max_parallel_starts <= config.max_instances as usize
                && (1..=300).contains(&config.startup_timeout_secs)
                && (1..=300).contains(&config.stop_timeout_secs),
            "invalid Firecracker identity range or lifecycle concurrency"
        );
        let configuration = crate::config::RuntimeRegistryConfig {
            microvm: config.clone(),
            ..Default::default()
        };
        configuration.validate()?;
        let sandbox = SandboxSupport::default();

        let checked = config.clone();
        let image_service = images.clone();
        let instance_store = store.clone();
        let (tools, lock, records, gpu_addresses) = tokio::task::spawn_blocking(move || {
            // On a new node, check all launch tools before host initialization
            // changes cgroups, takes directory locks or disables core dumps.
            let tools = match Tools::check(&checked) {
                Ok(tools) => Ok(Arc::new(tools)),
                Err(error) if recover => Err(format!("{error:#}")),
                Err(error) => return Err(error),
            };

            if !recover {
                image_service.check_preparation_tools()?;
            }

            let lock = host::initialize(&checked, node_id)?;
            let mut records = instance_store.list()?;
            records.retain(|record| record.runtime.backend_kind == "firecracker");

            let gpu_addresses = if checked.enabled {
                vfio::discover(checked.gpu_pci_addresses.as_deref(), &records)
            } else {
                Vec::new()
            };

            Ok::<_, anyhow::Error>((tools, lock, records, gpu_addresses))
        })
        .await??;
        let host_boot_id = procfs::sys::kernel::random::boot_id()?.parse()?;
        let image_health = images.restore_runtime_images().await;
        let ready = image_health.is_ok() && tools.is_ok();

        if let Err(error) = &tools {
            tracing::warn!(target: "task", "Firecracker launch tools are unavailable, retaining VM recovery: {error}");
        }

        if let Err(error) = image_health {
            if !recover {
                return Err(error.into());
            }

            tracing::warn!(target: "task", "Firecracker image delivery is unavailable, retaining VM cleanup: {error}");
        }

        let free_uids = (config.uid_start..config.uid_start + config.max_instances).collect();
        let free_cids = (3..3 + config.max_instances).collect();
        let logs = store.logs(config.max_instances)?;
        let backend = Self {
            inner: Arc::new(Inner {
                operations: Arc::new(Semaphore::new(config.max_parallel_starts)),
                log_readers: Semaphore::new(logs::MAX_LOG_READERS),
                log_capture: Arc::new(Semaphore::new(1)),
                logs,
                config,
                gpu_addresses,
                node_id,
                host_boot_id,
                tools: RwLock::new(tools),
                images,
                volumes,
                store,
                tap_firewalls: Arc::default(),
                catalog: RwLock::new(Catalog {
                    free_uids,
                    free_cids,
                    ..Default::default()
                }),
                guests: Guests::new().await.map_err(anyhow::Error::from)?,
                ready: AtomicBool::new(ready),
                sandbox,
                nvidia_sandbox: SandboxSupport::default(),
                _lock: lock,
            }),
        };

        backend.restore(records).await?;

        Ok(backend)
    }

    /// Requires verified tools for new launches while existing VMs use their saved process identity.
    fn tools(&self) -> RuntimeResult<Arc<Tools>> {
        self.inner.tools.read().as_ref().cloned().map_err(failure)
    }

    /// Resolves an owned handle or workload name, including after daemon recovery.
    fn instance(&self, handle: &str) -> RuntimeResult<Arc<Mutex<Instance>>> {
        let catalog = self.inner.catalog.read();

        catalog
            .instances
            .get(handle)
            .or_else(|| {
                catalog
                    .names
                    .get(handle)
                    .and_then(|id| catalog.instances.get(id))
            })
            .cloned()
            .ok_or_else(|| RuntimeError::NotFound(handle.into()))
    }

    /// Persists the operation before its side effects and before reporting completion.
    fn save(&self, instance: &mut Instance, stage: Stage) -> RuntimeResult<()> {
        let previous = instance.state.stage;
        instance.state.stage = stage;
        instance.record.backend_state = instance.state.encode();

        if let Err(error) = self.inner.store.put(&instance.record) {
            instance.state.stage = previous;
            return Err(failure(error));
        }

        Ok(())
    }

    /// Keeps launch mutations alive after caller cancellation, with bounded concurrency.
    async fn mutate(&self, handle: &str, operation: lifecycle::Mutation) -> RuntimeResult<()> {
        let permit = self
            .inner
            .operations
            .clone()
            .try_acquire_owned()
            .map_err(|_| failure("Firecracker lifecycle queue is full"))?;
        let instance = self.instance(handle)?;
        let backend = self.clone();

        tokio::spawn(async move {
            let _permit = permit;
            let mut instance = instance.lock().await;
            backend.apply(&mut instance, operation).await
        })
        .await
        .map_err(failure)?
    }

    /// Checks process ownership afresh before every VM control operation or signal.
    fn owned_process(&self, instance: &Instance) -> Result<Option<OwnedProcess>> {
        let process = if let Some(identity) = instance.record.process {
            OwnedProcess::open(
                identity,
                self.inner.host_boot_id,
                instance.state.uid,
                &instance.paths.root,
                &instance.paths.cgroup,
            )?
        } else {
            None
        };

        if process.is_none() {
            ensure!(
                process::members(&instance.paths.cgroup)?.is_empty(),
                "microVM cgroup is occupied without a verified owner"
            );
        }

        Ok(process)
    }

    /// Addresses a boot using both the saved guest build and a unique launch identity.
    fn endpoint(&self, instance: &Instance) -> Endpoint {
        Endpoint {
            socket: instance.paths.root.join("vsock"),
            identity: Identity::for_build(
                instance.state.guest_build.clone(),
                instance.paths.id.clone(),
            ),
            timeout: Duration::from_secs(self.inner.config.startup_timeout_secs),
            boot_generation: instance.record.boot_generation,
        }
    }

    /// Converts the guest protocol reply without permitting a host PID to escape inspection.
    async fn guest_status(
        &self,
        instance: &Instance,
        operation: Operation,
    ) -> RuntimeResult<Status> {
        let mut endpoint = self.endpoint(instance);
        let inspect = matches!(operation, Operation::Inspect);
        if inspect {
            endpoint.timeout = endpoint.timeout.min(io::IO_CONNECT_TIMEOUT);
        }

        match self.inner.guests.request(endpoint, operation).await? {
            Reply::Status(status) => Ok(status),
            _ => Err(failure("unexpected guest status reply")),
        }
    }

    /// Retains actual application results while distinguishing a stopped process from a stopped VMM.
    fn observe(&self, instance: &mut Instance, status: Status) -> RuntimeResult<()> {
        let keeps_disk = instance
            .image
            .as_ref()
            .is_some_and(|image| image.session_disk.is_some());
        let needs_flush = keeps_disk || !instance.state.volumes.is_empty();
        let stage = match status.phase {
            Phase::AwaitingConfiguration => {
                return Err(failure("guest lost its accepted configuration"));
            }
            Phase::Configured => Stage::Configured,

            // Start and inspection see natural exits. A stop request can also
            // return zero, but it never passes through this observation.
            Phase::Exited if needs_flush && status.exit_code == 0 && status.pid != 0 => {
                Stage::AwaitingFlush
            }
            Phase::Running | Phase::Stopping | Phase::Exited => Stage::Running,
        };
        let exit_code = if status.phase == Phase::Exited {
            Some(status.exit_code)
        } else {
            instance.state.exit_code
        };

        if instance.state.stage == stage
            && instance.state.guest_pid == status.pid
            && instance.state.exit_code == exit_code
            && instance.state.error.is_empty()
        {
            return Ok(());
        }

        instance.state.guest_pid = status.pid;
        instance.state.exit_code = exit_code;
        instance.state.error.clear();

        if let Err(error) = self.save(instance, stage) {
            // A cached zero would skip inspection on retry and bypass the guest flush.
            if stage == Stage::AwaitingFlush {
                instance.state.exit_code = None;
            }

            return Err(error);
        }

        Ok(())
    }

    /// Reads only startup states from disk so live or stopping guests still require inspection.
    fn inspect_startup(&self, runtime_id: &str) -> RuntimeResult<Option<RuntimeInfo>> {
        let id = {
            let catalog = self.inner.catalog.read();
            let handle = if catalog.instances.contains_key(runtime_id) {
                runtime_id
            } else {
                let Some(handle) = catalog.names.get(runtime_id) else {
                    return Ok(None);
                };

                handle.as_str()
            };
            Uuid::parse_str(handle).map_err(failure)?
        };
        let Some(record) = self.inner.store.get(id).map_err(failure)? else {
            return Ok(None);
        };
        let state = State::decode(&record.backend_state).map_err(failure)?;
        let startup = matches!(
            state.stage,
            Stage::Created
                | Stage::Preparing
                | Stage::Prepared
                | Stage::Booting
                | Stage::Configuring
                | Stage::Configured
                | Stage::Starting
        );

        Ok((startup || state.startup_failed).then(|| Self::info(&record, &state)))
    }

    /// Builds runtime inventory from durable host ownership and the latest guest observation.
    fn info(record: &RuntimeInstanceRecord, state: &State) -> RuntimeInfo {
        let running =
            state.stage == Stage::Running && state.exit_code.is_none() && !state.startup_failed;
        let saving = matches!(state.stage, Stage::AwaitingFlush | Stage::Flushed);
        let status = if state.startup_failed {
            "failed"
        } else if state.stage == Stage::Conflict {
            "error"
        } else if state.exit_code.is_some() && !saving {
            "exited"
        } else {
            match state.stage {
                Stage::Created => "created",
                Stage::Preparing => "preparing",
                Stage::Prepared => "prepared",
                Stage::Booting => "booting",
                Stage::Configuring => "configuring",
                Stage::Configured => "configured",
                Stage::Starting => "starting",
                Stage::Running => "running",
                Stage::Stopping | Stage::AwaitingFlush | Stage::Flushed => "stopping",
                Stage::Stopped if !state.error.is_empty() => "dead",
                Stage::Stopped => "stopped",
                Stage::Removing => "removing",
                Stage::Conflict => "error",
            }
        };

        RuntimeInfo {
            id: record.runtime.handle.clone(),
            name: state.name.clone(),
            image: state.image_digest.clone(),
            labels: state.labels.clone(),
            status: status.into(),
            state: RuntimeStateInfo {
                raw_status: Some(status.into()),
                running: Some(running),
                pid: None,
                exit_code: if state.startup_failed || saving {
                    None
                } else {
                    state.exit_code
                },
                error: (!state.error.is_empty()).then(|| state.error.clone()),
            },
            created: state.created,
            config: RuntimeConfigInfo {
                image_owner: Some(crate::images::ImageOwner {
                    workload_id: record.workload_id,
                    task_epoch: record.task_epoch,
                    launch_attempt: state.attempt,
                }),
                tty: Some(state.tty),
            },
            block_volume_ids: state
                .volumes
                .iter()
                .map(|key| *key.volume_id().as_uuid())
                .collect(),
            ..Default::default()
        }
    }
}

#[async_trait]
impl RuntimeBackend for FirecrackerRuntimeBackend {
    /// Supplies the total local startup budget, including preparation of the VM's files.
    fn startup_timeout(&self) -> Option<Duration> {
        Some(Duration::from_secs(self.inner.config.startup_timeout_secs))
    }

    /// Keeps slots reserved during disk preparation and until instance cleanup finishes.
    fn owned_slots(&self) -> RuntimeResult<BTreeMap<u64, Uuid>> {
        Ok(self.inner.catalog.read().slots.clone())
    }

    /// Checks a slot without waiting for its disk preparation or boot to finish.
    fn owns_slot(&self, slot_id: u64) -> RuntimeResult<bool> {
        Ok(self.inner.catalog.read().slots.contains_key(&slot_id))
    }

    /// Supply the scheduler with the devices that passed the worker's VFIO checks.
    fn vfio_gpu_addresses(&self) -> &[String] {
        &self.inner.gpu_addresses
    }

    /// Look up the operator's measurements for an isolated GPU without rebinding its driver.
    fn vfio_gpu_capabilities(&self, address: &str) -> Option<&crate::gpu::GpuCapabilities> {
        self.inner.config.gpu_capabilities.get(address)
    }

    /// Protect pending launches and recovered instances from premature GPU release.
    fn owned_gpus(&self) -> BTreeMap<String, Uuid> {
        self.inner.catalog.read().gpus.clone()
    }

    /// Check a single GPU without copying the device assignments of other VMs.
    fn owns_gpu(&self, device_id: &str) -> bool {
        self.inner.catalog.read().gpus.contains_key(device_id)
    }

    /// Records the private disk and launch identity before a jail or host process can exist.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<RuntimeHandle> {
        let permit = self
            .inner
            .operations
            .clone()
            .try_acquire_owned()
            .map_err(|_| failure("Firecracker lifecycle queue is full"))?;
        let backend = self.clone();

        tokio::spawn(async move {
            let _permit = permit;
            backend
                .create(request)
                .await
                .map_err(|error| match error.downcast::<RuntimeError>() {
                    Ok(error) => error,
                    Err(error) => failure(error),
                })
        })
        .await
        .map_err(failure)?
    }

    /// Starts only the jailed VMM API, leaving the guest and application unstarted.
    async fn prepare_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        self.mutate(runtime_id, lifecycle::Mutation::Prepare).await
    }

    /// Lets the network layer provision only TAPs reserved for this launch.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        network_id: Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let instance = self.instance(runtime_id)?;
        let instance = instance.lock().await;

        if !matches!(
            instance.state.stage,
            Stage::Prepared | Stage::Configured | Stage::Starting | Stage::Running
        ) {
            return Ok(None);
        }

        let reserved = instance
            .state
            .networks
            .iter()
            .any(|network| network.config.network_id == network_id);

        Ok(reserved.then(|| RuntimeAttachmentTarget::TapDevice(instance.tap_target(network_id))))
    }

    /// Boots and configures the guest even for workloads without network attachments.
    async fn configure_instance_networks(
        &self,
        runtime_id: &str,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        self.mutate(
            runtime_id,
            lifecycle::Mutation::Configure(networks.to_vec()),
        )
        .await
    }

    /// Starts only the application after the guest has accepted its complete configuration.
    async fn start_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        self.mutate(runtime_id, lifecycle::Mutation::Start).await
    }

    /// Stops the application, then confirms VMM exit before attachments can be released.
    async fn stop_instance(
        &self,
        runtime_id: &str,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        self.mutate(runtime_id, lifecycle::Mutation::Stop(timeout))
            .await
    }

    /// Releases the old VMM's resources so shutdown can stop storage before the next boot.
    async fn release_stopped_boot(&self, runtime_id: &str) -> RuntimeResult<()> {
        self.mutate(runtime_id, lifecycle::Mutation::ReleaseStoppedBoot)
            .await
    }

    /// Runs probes and lifecycle commands through the guest's application policy.
    async fn exec_instance(
        &self,
        runtime_id: &str,
        command: &[String],
        timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.exec_guest(runtime_id, command, timeout).await
    }

    /// Streams an exec command through the same guest policy as probes and captured exec.
    async fn exec_instance_stream(
        &self,
        runtime_id: &str,
        options: &RuntimeExecOptions,
        output: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        input: tokio::sync::mpsc::Receiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.exec_guest_stream(runtime_id, options, output, input)
            .await
    }

    /// Attaches to this boot's existing workload process and its supervisor-owned streams.
    async fn attach_instance(
        &self,
        runtime_id: &str,
        options: &RuntimeAttachOptions,
        output: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        input: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        self.attach_guest(runtime_id, options, output, input).await
    }

    /// Reads application stdout and stderr without using the Firecracker kernel console.
    async fn stream_instance_logs(
        &self,
        runtime_id: &str,
        options: &RuntimeLogsOptions,
        output: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        self.stream_guest_logs(runtime_id, options, output).await
    }

    /// Samples the application and VMM separately so guest overhead does not affect autoscaling.
    async fn sample_instance_usage(&self, runtime_id: &str) -> RuntimeResult<RuntimeUsageSample> {
        self.guest_usage(runtime_id).await
    }

    /// Calls out the guest operations exposed by this backend through the runtime API.
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            exec: true,
            interactive_exec: true,
            logs: true,
            attach: true,
            ..Default::default()
        }
    }

    /// Requires a new launch because plaintext configuration is not persisted for replay.
    async fn restart_instance(
        &self,
        _runtime_id: &str,
        _timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        Err(failure(
            "Firecracker restart requires a new workload launch",
        ))
    }

    /// Completes durable cleanup before returning the host identity or storage reservation.
    async fn remove_instance(
        &self,
        runtime_id: &str,
        force: bool,
        _remove_volumes: bool,
    ) -> RuntimeResult<()> {
        if matches!(self.instance(runtime_id), Err(RuntimeError::NotFound(_))) {
            return Ok(());
        }

        self.mutate(runtime_id, lifecycle::Mutation::Remove(force))
            .await
    }

    /// Refreshes guests with bounded concurrency so one unavailable guest cannot hide
    /// other instances or consume an unbounded number of control requests.
    async fn list_instances(&self, _scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>> {
        use futures::stream::{self, StreamExt};

        let instances = self
            .inner
            .catalog
            .read()
            .instances
            .values()
            .cloned()
            .collect::<Vec<_>>();
        let capture = self.inner.log_capture.clone().try_acquire_owned().ok();
        let collect_logs = capture.is_some();
        let (result, targets): (Vec<_>, Vec<_>) = stream::iter(instances)
            .map(|instance| async move {
                let mut instance = instance.lock().await;
                let observation = self.refresh(&mut instance).await;
                let mut info = Self::info(&instance.record, &instance.state);

                let target = if let Err(error) = observation {
                    info.status = "unknown".into();
                    info.state.raw_status = Some("unknown".into());
                    info.state.running = None;
                    info.state.error = Some(error.to_string());
                    None
                } else {
                    (collect_logs && instance.state.stage == Stage::Running)
                        .then(|| self.log_target(&instance))
                };

                (info, target)
            })
            .buffer_unordered(16)
            .unzip()
            .await;

        if let Some(permit) = capture {
            self.collect_logs(permit, targets.into_iter().flatten().collect());
        }

        Ok(result)
    }

    /// Reports durable startup progress while the launch operation owns the instance lock.
    async fn inspect_instance(&self, runtime_id: &str) -> RuntimeResult<RuntimeInfo> {
        let instance = self.instance(runtime_id)?;
        let mut instance = match instance.try_lock() {
            Ok(guard) => guard,
            Err(_) => {
                if let Some(info) = self.inspect_startup(runtime_id)? {
                    return Ok(info);
                }

                instance.lock().await
            }
        };
        self.refresh(&mut instance).await?;

        Ok(Self::info(&instance.record, &instance.state))
    }

    /// Keeps registry authorization and preparation in the image service rather than the VMM.
    async fn pull_image(
        &self,
        _image: &str,
        _registry_auth: Option<&RegistryAuth>,
    ) -> RuntimeResult<()> {
        Err(failure(
            "Firecracker requires an image-service prepared application disk",
        ))
    }

    /// Rechecks launch dependencies and reclaims rejected boot files after their jails are gone.
    async fn check_health(&self) -> RuntimeResult<()> {
        let retry_tools = self.inner.tools.read().is_err();

        if retry_tools {
            let config = self.inner.config.clone();
            let tools = tokio::task::spawn_blocking(move || {
                Tools::check(&config)
                    .map(Arc::new)
                    .map_err(|error| format!("{error:#}"))
            })
            .await
            .map_err(failure)?;
            *self.inner.tools.write() = tools;
        }

        if let Err(error) = self.tools() {
            self.inner.ready.store(false, Ordering::Release);
            return Err(error);
        }

        if let Err(error) = self.inner.images.restore_runtime_images().await {
            self.inner.ready.store(false, Ordering::Release);
            return Err(failure(error));
        }
        self.inner
            .images
            .cleanup_rejected_boots()
            .await
            .map_err(failure)?;

        let health = tokio::task::spawn_blocking(|| {
            kvm_ioctls::Kvm::new()
                .and_then(|kvm| kvm.create_vm())
                .map(|_| ())
                .map_err(failure)
        })
        .await
        .map_err(failure)?;
        self.inner.ready.store(health.is_ok(), Ordering::Release);

        health
    }

    /// Publishes host features and the sandbox capability of the currently selected guest.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        if !self.inner.ready.load(Ordering::Acquire) {
            return RuntimeSupportProfile::from_contracts([]);
        }

        let nvidia = if self.inner.gpu_addresses.is_empty() {
            None
        } else {
            self.inner.images.selected_guest_reference(true).ok()
        };
        let mut support = RuntimeSupportProfile::from_firecracker_contracts(
            self.inner.config.overhead,
            [SECRET_FILES, "tty"]
                .into_iter()
                .chain(
                    std::iter::once(NETWORK_ATTACHMENTS)
                        .filter(|_| crate::network::attachment::tap_available()),
                )
                .chain(nvidia.as_ref().map(|_| GPU))
                .chain(std::iter::once(VOLUME_MOUNTS).filter(|_| self.inner.volumes.is_some()))
                .map(str::to_owned)
                .chain(self.capabilities().feature_flags()),
            self.inner.sandbox.can_schedule_sandboxed_workloads(|| {
                self.inner.images.selected_guest_reference(false).ok()
            }),
        );

        if !self
            .inner
            .nvidia_sandbox
            .can_schedule_sandboxed_workloads(|| nvidia)
        {
            for contract in &mut support.contracts {
                if contract.isolation_mode == IsolationMode::Sandboxed {
                    contract.feature_flags.retain(|flag| flag != GPU);
                }
            }
        }

        support
    }
}

/// Keeps host lifecycle failures separate from application exit codes and configuration contents.
fn failure(error: impl std::fmt::Display) -> RuntimeError {
    RuntimeError::OperationFailed(format!("Firecracker: {error:#}"))
}
