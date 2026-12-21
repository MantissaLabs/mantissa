use anyhow::anyhow;
use std::collections::HashMap;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::images::{ImageOwner, SessionDisk};
use crate::runtime::types::{
    ResourceLimits, RuntimeCreateRequest, RuntimeError, RuntimeInstanceRef, RuntimeNetworkConfig,
    RuntimePortBinding, RuntimePortProtocol, RuntimeSandboxPolicy, RuntimeSupportContract,
    StartupDeadline,
};
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::workload::model::{
    ExecutionPlatform, IsolationMode, WorkloadEnvironmentVariable as TaskEnvironmentVariable,
    WorkloadOwner, WorkloadSecretFile, WorkloadVolumeMount as TaskVolumeMount,
};
use crate::workload::types::{WorkloadPortBinding, WorkloadPortProtocol};

use super::{
    WorkloadManager, instance_already_running, is_name_conflict, wrap_create_error,
    wrap_existing_inspect_error, wrap_start_error,
};

const SANDBOX_LAUNCH: &str = "mantissa.sandbox_launch";

/// A name can be reused after a crash. Only accept the runtime that was
/// created for this exact sandbox assignment.
pub(super) fn matches_sandbox_launch(
    spec: &crate::workload::model::WorkloadSpec,
    info: &crate::runtime::types::RuntimeInfo,
) -> bool {
    info.labels.get(SANDBOX_LAUNCH).is_some_and(|identity| {
        identity == &format!("{}:{}:{}", spec.id, spec.task_epoch, spec.launch_attempt)
    })
}

/// Shared launch inputs used by single-task and batch local startup paths.
pub(super) struct InstanceLaunchRequest<'a> {
    pub boot: Option<&'a crate::images::PreparedBoot>,
    pub deadline: StartupDeadline,
    pub task_epoch: u64,
    pub launch_attempt: u64,
    pub slot_ids: &'a [u64],
    pub sandbox_policy: Option<&'a RuntimeSandboxPolicy>,
    pub execution_assignment: Option<&'a crate::workload::execution::ExecutionAssignment>,
    pub selected_runtime: Option<&'a crate::runtime::set::RuntimeSelection>,
    pub task_id: Uuid,
    pub task_name: &'a str,
    pub instance_name: &'a str,
    pub image: &'a crate::runtime::records::RuntimeImage,
    pub execution_platform: ExecutionPlatform,
    pub isolation_mode: IsolationMode,
    pub isolation_profile: Option<&'a str>,
    pub required_features: &'a [String],
    pub command: &'a [String],
    pub tty: bool,
    pub cpu_millis: u64,
    pub memory_bytes: u64,
    pub gpu: &'a mantissa_client::gpu::GpuRequest,
    pub gpu_device_ids: &'a [String],
    pub env: &'a [TaskEnvironmentVariable],
    pub secret_files: &'a [WorkloadSecretFile],
    pub volume_mounts: &'a [TaskVolumeMount],
    pub networks: &'a [Uuid],
    pub ports: &'a [WorkloadPortBinding],
    pub owner: Option<&'a WorkloadOwner>,
}

impl WorkloadManager {
    /// Launches an admitted workload through network reservation, backend preparation,
    /// host attachment provisioning, runtime configuration, and payload startup.
    ///
    /// Single-task and batch starts share this sequence. Callers hold the local launch barrier
    /// through final publication so daemon quiescence cannot interrupt a partial launch.
    pub(super) async fn launch_task_instance(
        &self,
        request: &InstanceLaunchRequest<'_>,
    ) -> Result<RuntimeInstanceRef, anyhow::Error> {
        anyhow::ensure!(
            request.cpu_millis > 0 && request.memory_bytes > 0,
            "launch requires nonzero application CPU and memory budgets"
        );
        let requirements = request
            .execution_assignment
            .map(|assignment| assignment.contract.clone())
            .unwrap_or_else(|| {
                RuntimeSupportContract::new(
                    request.execution_platform,
                    request.isolation_mode,
                    request.isolation_profile,
                )
                .with_features(request.required_features.iter().cloned())
            });
        if let Some(assignment) = request.execution_assignment {
            self.runtime.runtime_set.validate_assignment(assignment)?;
            anyhow::ensure!(
                assignment.resources.application_cpu_millis == request.cpu_millis
                    && assignment.resources.application_memory_bytes == request.memory_bytes,
                "launch limits differ from the saved resource assignment"
            );
        } else {
            anyhow::ensure!(
                request.execution_platform != ExecutionPlatform::MicroVm,
                "microVM launch requires a saved resource assignment"
            );
        }
        let selected = match request.selected_runtime {
            Some(selected) => selected.clone(),
            None => self.runtime.runtime_set.select(&requirements)?,
        };

        let result = async {
            let networks = request
                .deadline
                .run(
                    "reserving runtime networks",
                    self.plan_runtime_networks(
                        request.task_id,
                        request.instance_name,
                        request.networks,
                        request.owner.and_then(WorkloadOwner::as_service_replica),
                    ),
                )
                .await??;
            self.launch_prepared_task_instance(request, networks, &selected)
                .await
        }
        .await;

        let release_network_reservations = result.as_ref().is_err_and(|error| {
            !matches!(
                error.downcast_ref::<RuntimeError>(),
                Some(RuntimeError::CleanupPending(_))
            )
        });
        if release_network_reservations
            && let Err(error) = self
                .teardown_runtime_attachments(
                    request.task_id,
                    std::collections::HashSet::new(),
                    false,
                )
                .await
        {
            warn!(target: "task", task = %request.task_id, "failed to release network reservations after launch failure: {error:#}");
        }

        result
    }

    /// Creates backend state, prepares its attachment targets, configures networking, and
    /// starts the workload. Failed stages attempt runtime rollback before host link cleanup.
    async fn launch_prepared_task_instance(
        &self,
        request: &InstanceLaunchRequest<'_>,
        networks: Vec<RuntimeNetworkConfig>,
        selected_runtime: &crate::runtime::set::RuntimeSelection,
    ) -> Result<RuntimeInstanceRef, anyhow::Error> {
        let launch = ImageOwner {
            workload_id: request.task_id,
            task_epoch: request.task_epoch,
            launch_attempt: request.launch_attempt,
        };

        let check_session = |owner, view| {
            ClusterViewStore::check_launch_view(&self.runtime.database, view)?;
            self.core
                .agents
                .check_session_launch(owner, launch, request.volume_mounts)
        };
        let agent = request.owner.and_then(WorkloadOwner::as_agent_run);
        let session = match agent {
            Some(owner) if owner.bound_node_id.is_some() => {
                anyhow::ensure!(
                    request.execution_platform == ExecutionPlatform::MicroVm
                        && request.isolation_mode == IsolationMode::Sandboxed,
                    "session filesystem requires a sandboxed microVM"
                );

                let view = self.core.registry.cluster_view().active_view();
                check_session(owner, view)?;

                Some((owner, view))
            }
            Some(owner) if owner.restore_run_id.is_some() => {
                return Err(anyhow!("restoring an agent disk requires a bound node"));
            }
            _ => None,
        };

        let resource_limits =
            ResourceLimits::from_requests(request.cpu_millis, request.memory_bytes);

        debug!(
            target: "task",
            task = %request.task_id,
            instance = %request.instance_name,
            networks = ?request.networks,
            "launching runtime instance with networks"
        );

        // A task receives the resolver from the same plan as its gateway. Preserve the network
        // order in the manifest because it determines which DNS server the runtime tries first.
        let resolvers: HashMap<_, _> = networks
            .iter()
            .map(|network| (network.network_id, network.resolver))
            .collect();
        let mut seen = std::collections::HashSet::new();
        let servers: Vec<_> = request
            .networks
            .iter()
            .filter_map(|network| resolvers.get(network))
            .filter(|address| seen.insert(**address))
            .map(ToString::to_string)
            .collect();
        let dns_servers = (!servers.is_empty()).then_some(servers);

        let secrets = request
            .deadline
            .run(
                "preparing runtime secrets",
                self.resolve_runtime_secrets(request.env, request.secret_files),
            )
            .await??;
        let (attachments, block_volumes) = match request.execution_platform {
            ExecutionPlatform::MicroVm => (
                Vec::new(),
                self.resolve_runtime_block_volumes(request.volume_mounts)?,
            ),
            ExecutionPlatform::Oci => (
                self.resolve_runtime_volume_mounts(request.task_id, request.volume_mounts)
                    .await?,
                Vec::new(),
            ),
        };

        let session_disk = session.map(|(owner, _)| SessionDisk {
            session_id: owner.session_id,
            restore_run_id: owner.restore_run_id,
            volumes: block_volumes.iter().map(|volume| volume.key).collect(),
        });

        anyhow::ensure!(
            crate::gpu::valid_gpu_bindings(
                request.execution_platform,
                request.gpu.count,
                request.gpu_device_ids,
            ),
            "task {} requires {} distinct GPUs for {} execution",
            request.task_name,
            request.gpu.count,
            request.execution_platform.as_str()
        );

        // Protect the reservation before checking ownership. Docker cannot
        // report the container until creation has completed.
        let _gpu_launch;
        let gpu_device_ids = if request.gpu.is_empty() {
            None
        } else {
            Some(match request.execution_platform {
                ExecutionPlatform::MicroVm => request.gpu_device_ids.to_vec(),
                ExecutionPlatform::Oci => {
                    _gpu_launch = self
                        .runtime
                        .runtime_set
                        .begin_gpu_launch(request.gpu_device_ids)
                        .await?;
                    self.docker_gpu_ids(request).await?
                }
            })
        };

        let mut labels = HashMap::from([
            (
                "mantissa.workload_id".to_string(),
                request.task_id.to_string(),
            ),
            (
                "mantissa.execution_platform".to_string(),
                request.execution_platform.as_str().to_string(),
            ),
            (
                "mantissa.isolation_mode".to_string(),
                request.isolation_mode.as_str().to_string(),
            ),
        ]);
        let standalone = request
            .owner
            .and_then(WorkloadOwner::sandbox_expiry)
            .is_some();
        if standalone {
            labels.insert(
                SANDBOX_LAUNCH.into(),
                format!(
                    "{}:{}:{}",
                    launch.workload_id, launch.task_epoch, launch.launch_attempt
                ),
            );
        }

        for network in &networks {
            labels.insert(
                format!("mantissa.resolver.{}", network.network_id),
                network.resolver.to_string(),
            );
        }
        if let Some(profile) = request
            .isolation_profile
            .filter(|value| !value.trim().is_empty())
        {
            labels.insert(
                "mantissa.isolation_profile".to_string(),
                profile.trim().to_string(),
            );
        }

        let previous_attempt = if request.execution_platform == ExecutionPlatform::MicroVm {
            self.restart_for_launch(request.task_id, request.task_epoch, request.launch_attempt)?
                .map(|retry| retry.previous_attempt)
        } else {
            None
        };
        let create_request = RuntimeCreateRequest {
            session_disk,
            boot: request.boot.cloned(),
            startup_deadline: request.deadline,
            launch: Some(crate::runtime::records::RuntimeLaunchIdentity {
                node_id: self.local_node_id,
                workload_id: request.task_id,
                task_epoch: request.task_epoch,
                attempt: request.launch_attempt,
                previous_attempt,
                slot_ids: request.slot_ids.to_vec(),
            }),
            name: request.instance_name.to_string(),
            image: request.image.clone(),
            execution_platform: request.execution_platform,
            isolation_mode: request.isolation_mode,
            isolation_profile: request.isolation_profile.map(str::to_string),
            required_features: request.required_features.to_vec(),
            sandbox_policy: request.sandbox_policy.cloned(),
            labels: Some(labels),
            command: if request.command.is_empty() {
                None
            } else {
                Some(request.command.to_vec())
            },
            tty: request.tty,
            // Keep stdin open so later `tasks attach` sessions can forward input into shells and
            // other interactive entrypoints after the runtime instance has already been started.
            open_stdin: true,
            env_vars: (!secrets.env.is_empty()).then_some(secrets.env),
            secret_files: secrets.files,
            ports: request
                .ports
                .iter()
                .map(runtime_port_binding_from_workload)
                .collect(),
            attachments,
            block_volumes,
            resource_limits,
            reservation: request
                .execution_assignment
                .map(|assignment| assignment.resources),
            dns_servers,
            gpu_device_ids,
            networks: networks.clone(),
        };
        request.deadline.check("preparing the runtime instance")?;
        let retry_create_request = create_request.clone();
        let instance_id = match selected_runtime.create_instance(create_request).await {
            Ok(id) => id,
            Err(err) => {
                if is_name_conflict(&err) && !standalone {
                    match selected_runtime
                        .find_existing_instance(&retry_create_request)
                        .await
                    {
                        Ok(Some(existing_id)) => existing_id,
                        Ok(None) => {
                            debug!(
                                target: "task",
                                task = %request.task_id,
                                instance = %request.instance_name,
                                "name conflict had no resolvable existing instance, retrying create once"
                            );
                            match selected_runtime.create_instance(retry_create_request).await {
                                Ok(id) => id,
                                Err(retry_err) => {
                                    return Err(wrap_create_error(request.task_name, retry_err));
                                }
                            }
                        }
                        Err(inspect_err) => {
                            return Err(wrap_existing_inspect_error(
                                request.task_name,
                                inspect_err,
                            ));
                        }
                    }
                } else {
                    return Err(wrap_create_error(request.task_name, err));
                }
            }
        };

        let startup = async {
            if request.execution_platform == ExecutionPlatform::MicroVm {
                request
                    .deadline
                    .run(
                        "checking scheduler reservations",
                        self.validate_microvm_ownership(request),
                    )
                    .await??;
            }

            // Firecracker's worker retains its resources if a disk or volume call is still
            // finishing when the launch stops waiting. Rollback uses its own budget below.
            let prepared = request
                .deadline
                .run(
                    "preparing the runtime instance",
                    self.runtime.runtime_set.prepare_instance(&instance_id),
                )
                .await?;

            match prepared {
                Ok(()) => {}
                Err(error) if instance_already_running(&error) => {}
                Err(error) => return Err(wrap_start_error(request.task_name, error)),
            }

            self.apply_runtime_networks(request.task_id, &instance_id, &networks, request.deadline)
                .await?;

            // Copying the disk can outlast the view that admitted the run.
            // Check the view and cancellation before the guest gets the prompt.
            if let Some((owner, view)) = session {
                check_session(owner, view)?;
            }

            if standalone {
                let spec = self.load_spec(request.task_id).await?;
                anyhow::ensure!(
                    !spec.sandbox_expired()
                        && spec.state == crate::workload::model::WorkloadPhase::Creating,
                    "sandbox stopped or expired during startup"
                );
            }

            self.runtime
                .runtime_set
                .start_instance(&instance_id)
                .await
                .map_err(|error| wrap_start_error(request.task_name, error))?;

            if standalone {
                // Starting the process alone cannot prove the helper applied its policy.
                let probe = [
                    mantissa_sandbox_policy::MANTISSA_SANDBOX_HELPER_PATH.to_owned(),
                    mantissa_sandbox_policy::CHECK_READY.to_owned(),
                    request.task_id.simple().to_string(),
                ];
                let ready = self
                    .runtime
                    .runtime_set
                    .exec_instance(
                        &instance_id,
                        &probe,
                        Some(std::time::Duration::from_secs(8)),
                    )
                    .await?;

                anyhow::ensure!(
                    ready.exit_code == Some(0),
                    "sandbox helper failed its readiness check"
                );
            }

            Ok(())
        }
        .await;

        if let Err(error) = startup {
            if request.execution_platform == ExecutionPlatform::MicroVm {
                self.remove_instance_bounded(
                    &instance_id,
                    true,
                    true,
                    std::time::Duration::from_secs(10),
                )
                .await
                .map_err(|cleanup| {
                    RuntimeError::CleanupPending(format!(
                        "{error:#}. Runtime removal failed: {cleanup}"
                    ))
                })?;
            } else {
                self.rollback_instance_launch(&instance_id, "runtime startup stage failed")
                    .await;
            }

            return Err(error);
        }

        Ok(instance_id)
    }

    /// Check committed slots and GPUs after any pending releases finish. Later
    /// releases see the new runtime record and wait for the VM to be removed.
    async fn validate_microvm_ownership(
        &self,
        request: &InstanceLaunchRequest<'_>,
    ) -> anyhow::Result<()> {
        let _release = self.runtime.runtime_set.slot_release_guard().await;
        let snapshot = self.core.scheduler.snapshot().await?.ok_or_else(|| {
            anyhow!("scheduler snapshot is unavailable before microVM preparation")
        })?;
        let owned = snapshot
            .slots
            .iter()
            .filter(|slot| {
                matches!(&slot.state, crate::scheduler::SlotState::Reserved(owner)
                if owner.owner == self.local_node_id && owner.task_id == Some(request.task_id))
            })
            .map(|slot| slot.slot_id)
            .collect::<std::collections::HashSet<_>>();

        for slot_id in request.slot_ids {
            anyhow::ensure!(
                owned.contains(slot_id),
                "microVM task no longer owns scheduler slot {slot_id}"
            );
        }

        for id in request.gpu_device_ids {
            self.owned_gpu(&snapshot, request, id)?;
        }

        Ok(())
    }

    /// Bind Docker to the reserved physical cards. A scheduler alias such as
    /// "0" can identify a different GPU in Docker after a driver restart.
    async fn docker_gpu_ids(
        &self,
        request: &InstanceLaunchRequest<'_>,
    ) -> anyhow::Result<Vec<String>> {
        if let Some(reason) = crate::gpu::gpu_runtime_status().reason() {
            return Err(anyhow!("{reason}"));
        }

        let snapshot = self
            .core
            .scheduler
            .snapshot()
            .await?
            .ok_or_else(|| anyhow!("scheduler snapshot unavailable while validating GPUs"))?;
        let mut ids = Vec::with_capacity(request.gpu_device_ids.len());
        for id in request.gpu_device_ids {
            let device = self.owned_gpu(&snapshot, request, id)?;
            let uuid = device
                .uuid
                .as_ref()
                .ok_or_else(|| anyhow!("Docker GPU {id} has no verified UUID"))?;
            ids.push(uuid.clone());
        }

        Ok(ids)
    }

    /// Verify that the card still matches the request and belongs to this task
    /// before either runtime can use a plan that may have been cancelled.
    fn owned_gpu<'a>(
        &self,
        snapshot: &'a crate::scheduler::SchedulerSnapshot,
        request: &InstanceLaunchRequest<'_>,
        id: &str,
    ) -> anyhow::Result<&'a crate::scheduler::GpuDevice> {
        let device = super::assigned_gpu(snapshot, request.task_id, id, request.gpu)?;
        anyhow::ensure!(
            matches!(&device.state, crate::scheduler::GpuDeviceState::Reserved(owner)
                if owner.owner == self.local_node_id && owner.task_id == Some(request.task_id)),
            "task {} no longer owns GPU {id}",
            request.task_id
        );

        Ok(device)
    }
}

/// Converts one workload port binding into the runtime backend create request format.
fn runtime_port_binding_from_workload(binding: &WorkloadPortBinding) -> RuntimePortBinding {
    RuntimePortBinding {
        target_port: binding.target_port,
        host_port: binding.host_port,
        host_ip: binding.host_ip.clone(),
        protocol: match binding.protocol {
            WorkloadPortProtocol::Tcp => RuntimePortProtocol::Tcp,
            WorkloadPortProtocol::Udp => RuntimePortProtocol::Udp,
        },
    }
}
