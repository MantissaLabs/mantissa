//! RuntimeBackend implementation for Docker.
//!
//! This file holds the high-level lifecycle operations exposed through the
//! generic runtime trait. The helpers it calls live in sibling modules so the
//! trait implementation stays focused on the scheduler-facing behavior.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use bollard::auth::DockerCredentials;
use bollard::container::AttachContainerResults;
use bollard::errors::Error as BollardError;
use bollard::models::{
    ContainerCreateBody, ContainerMemoryStats, ContainerSummaryStateEnum, EventMessageTypeEnum,
    HostConfig, PortBinding, RestartPolicy, RestartPolicyNameEnum,
};
use bollard::query_parameters::{
    AttachContainerOptionsBuilder, CreateContainerOptions, CreateImageOptions, EventsOptions,
    InspectContainerOptions, ListContainersOptions, LogsOptionsBuilder, RemoveContainerOptions,
    RestartContainerOptions, StartContainerOptions, StatsOptionsBuilder, StopContainerOptions,
};
use futures::StreamExt;
use log::{debug, info, trace, warn};
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};

use crate::runtime::registry_auth::RegistryAuth;
use crate::runtime::types::RuntimeSupportContract;
use crate::runtime::types::{
    RuntimeAttachOptions, RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities,
    RuntimeCreateRequest, RuntimeError, RuntimeEvents, RuntimeExecInput, RuntimeExecOptions,
    RuntimeExecResult, RuntimeInfo, RuntimeListScope, RuntimeLogFrame, RuntimeLogsOptions,
    RuntimeNetworkConfig, RuntimePortBinding, RuntimeResult, RuntimeSupportProfile,
    RuntimeUsageSample,
};
use crate::workload::model::{ExecutionPlatform, IsolationMode};

use super::conversions::{
    classify_runtime_error, runtime_info_from_inspect, runtime_info_from_list_entry,
    runtime_log_frame_from_output,
};
use super::gpu::{GPU_ASSIGNED_LABEL, GPU_UUIDS_LABEL};
use super::images::PullProgressLogState;
use super::interactive::AttachBridgeIo;
use super::secrets::StagedSecrets;
use super::{
    DOCKER_NONO_PROFILE, DOCKER_SANDBOXED_PROFILE, DOCKER_STANDARD_PROFILE, DockerRuntimeBackend,
    SANDBOX_CHECK_LABEL, WORKLOAD_ID_LABEL,
};

#[async_trait]
impl RuntimeBackend for DockerRuntimeBackend {
    /// Confirm which physical cards Docker can still use. Exited containers
    /// may remain for log inspection after their processes have released the GPU.
    async fn attached_gpu_uuids(&self) -> RuntimeResult<HashSet<String>> {
        let options = ListContainersOptions {
            all: true,
            filters: Some(HashMap::from([(
                "label".into(),
                vec![format!("{GPU_ASSIGNED_LABEL}=true")],
            )])),
            ..Default::default()
        };
        let containers = tokio::time::timeout(
            Duration::from_secs(2),
            self.docker.list_containers(Some(options)),
        )
        .await
        .map_err(|_| RuntimeError::OperationFailed("Docker GPU inventory timed out".into()))?
        .map_err(|error| RuntimeError::backend(None, error.to_string()))?;

        let mut attached = HashSet::new();
        for container in containers {
            if matches!(
                container.state,
                Some(ContainerSummaryStateEnum::EXITED | ContainerSummaryStateEnum::DEAD)
            ) {
                continue;
            }

            let ids = container
                .labels
                .as_ref()
                .and_then(|labels| labels.get(GPU_UUIDS_LABEL))
                .filter(|ids| !ids.is_empty())
                .ok_or_else(|| {
                    RuntimeError::OperationFailed("Docker GPU assignment lacks UUIDs".into())
                })?;

            attached.extend(ids.split(',').map(str::to_owned));
        }

        Ok(attached)
    }

    /// Checks sandboxed launches before creating the workload with its requested Docker settings.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<String> {
        let RuntimeCreateRequest {
            name,
            image,
            session_disk,
            execution_platform: _execution_platform,
            isolation_mode,
            isolation_profile: _isolation_profile,
            required_features,
            sandbox_policy,
            labels,
            command,
            tty,
            open_stdin,
            env_vars,
            secret_files,
            ports,
            mut attachments,
            block_volumes,
            resource_limits,
            reservation: _,
            dns_servers,
            gpu_device_ids,
            networks: _,
            boot: _,
            launch,
            startup_deadline: _,
        } = request;

        if session_disk.is_some() {
            return Err(RuntimeError::OperationFailed(
                "session disks require a microVM".into(),
            ));
        }

        let crate::runtime::records::RuntimeImage::Oci(image) = image else {
            return Err(RuntimeError::OperationFailed(
                "Docker requires an OCI reference rather than a prepared guest disk".into(),
            ));
        };
        if !block_volumes.is_empty() {
            return Err(RuntimeError::OperationFailed(
                "Docker requires a host mount for replicated volumes".into(),
            ));
        }

        let mut sandbox_policy = match isolation_mode {
            IsolationMode::Standard => None,
            IsolationMode::Sandboxed => Some(sandbox_policy.ok_or_else(|| {
                RuntimeError::OperationFailed(
                    "sandboxed Docker workloads require an explicit sandbox policy".to_string(),
                )
            })?),
        };

        let gpu_ids = gpu_device_ids.unwrap_or_default();
        let gpu_required = required_features.iter().any(|flag| flag == "gpu");
        let gpu_assigned = !gpu_ids.is_empty();
        if gpu_required != gpu_assigned {
            return Err(RuntimeError::OperationFailed(
                "Docker GPU bindings must match the admitted GPU feature".into(),
            ));
        }

        let mut env = env_vars.as_deref().cloned().unwrap_or_default();
        let device_requests =
            super::gpu::configure(gpu_ids, &mut env, sandbox_policy.as_mut()).await?;

        let mut labels = labels.unwrap_or_default();
        super::gpu::set_labels(&mut labels, device_requests.as_deref());
        labels.insert(SANDBOX_CHECK_LABEL.into(), "false".into());

        let staged = StagedSecrets::prepare(
            secret_files,
            launch.as_ref().map(|launch| launch.workload_id),
        )
        .await?;
        if let Some(secrets) = &staged {
            attachments.extend(secrets.attachments.iter().cloned());
        }

        // Mantissa records the application result before deciding whether to run it again.
        let mut host_config = HostConfig {
            device_requests,
            binds: super::conversions::docker_bind_mounts(&attachments)?,
            restart_policy: Some(RestartPolicy {
                name: Some(RestartPolicyNameEnum::NO),
                maximum_retry_count: None,
            }),
            ..Default::default()
        };

        super::conversions::apply_resource_limits(&mut host_config, &resource_limits)?;

        if let Some(servers) = dns_servers {
            host_config.dns = Some(servers.clone());
            info!(target: "task", "configured container dns for {name}: {servers:?}");
        } else {
            warn!(
                target: "task",
                "no custom dns configured for {name}; falling back to docker defaults"
            );
        }

        let exposed_ports = exposed_port_keys(&ports);
        let port_bindings = docker_port_bindings(&ports);
        if !port_bindings.is_empty() {
            host_config.port_bindings = Some(port_bindings);
        }

        let mut config = ContainerCreateBody {
            image: Some(image.clone()),
            labels: Some(labels),
            tty: Some(tty),
            open_stdin: Some(open_stdin),
            env: Some(env),
            cmd: command,
            exposed_ports: (!exposed_ports.is_empty()).then_some(exposed_ports),
            host_config: Some(host_config),
            ..Default::default()
        };

        if let Some(policy) = sandbox_policy {
            let standalone = required_features
                .iter()
                .any(|flag| flag == mantissa_sandbox_policy::SANDBOX_SESSION);
            self.prepare_sandboxed_create(
                &mut config,
                (!standalone).then_some(image.as_str()),
                &policy,
            )
            .await?;
            self.check_sandbox(&config, launch.as_ref()).await?;
        }

        // Set container name options
        let options = Some(CreateContainerOptions {
            name: Some(name.clone()),
            ..Default::default()
        });

        debug!("Creating container '{name}' with image '{image}'");

        // Create the container
        let response = self.docker.create_container(options, config).await;
        let rejected = matches!(
            &response,
            Err(BollardError::DockerResponseServerError {
                status_code: 400..=499,
                ..
            })
        );

        // Docker might have created the container before a connection failure.
        // Retain its bind sources until workload cleanup can inspect inventory.
        if let Some(secrets) = staged
            && !rejected
        {
            secrets.retain();
        }
        let response = response.map_err(|err| classify_runtime_error(&name, err))?;

        if !response.warnings.is_empty() {
            for warning in response.warnings {
                debug!("Container creation warning: {warning}");
            }
        }

        info!("Container '{name}' created with ID: {}", response.id);

        Ok(response.id)
    }

    /// Starts the Docker process so the host can configure its network namespace.
    async fn prepare_instance(&self, container_id: &str) -> RuntimeResult<()> {
        debug!("Starting container: {container_id}");

        self.run_unit_runtime_call(
            container_id,
            "Container started",
            self.docker
                .start_container(container_id, None::<StartContainerOptions>),
        )
        .await
    }

    /// Completes startup for an OCI process already started to expose its namespace.
    async fn start_instance(&self, _runtime_id: &str) -> RuntimeResult<()> {
        Ok(())
    }

    /// Resolves each requested network through this OCI process's live namespace.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        _network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let info = self.inspect_instance(runtime_id).await?;
        Ok(info
            .state
            .pid
            .filter(|pid| *pid > 0)
            .and_then(|pid| i32::try_from(pid).ok())
            .map(RuntimeAttachmentTarget::NetworkNamespacePid))
    }

    /// Host namespace provisioning has already applied network settings for this OCI process.
    async fn configure_instance_networks(
        &self,
        _runtime_id: &str,
        _networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        Ok(())
    }

    /// Stops one Docker container.
    async fn stop_instance(
        &self,
        container_id: &str,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        let seconds = timeout.map(|value| value.as_secs() as i64);
        debug!("Stopping container: {container_id} (timeout: {seconds:?}s)");
        let effective_seconds = Self::timeout_seconds_or_default(timeout, 10);

        self.run_unit_runtime_call(
            container_id,
            "Container stopped",
            self.docker.stop_container(
                container_id,
                Some(StopContainerOptions {
                    t: Some(effective_seconds),
                    ..Default::default()
                }),
            ),
        )
        .await
    }

    /// Executes one non-interactive command inside one Docker container.
    async fn exec_instance(
        &self,
        container_id: &str,
        command: &[String],
        timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        if command.is_empty() {
            return Err(RuntimeError::OperationFailed(
                "pre-stop command must contain at least one argument".to_string(),
            ));
        }

        debug!("Executing command in container: {container_id} ({command:?})");

        let exec_future = self.run_exec(container_id, command);
        match timeout {
            Some(limit) => match tokio::time::timeout(limit, exec_future).await {
                Ok(result) => result,
                Err(_) => Err(RuntimeError::Timeout),
            },
            None => exec_future.await,
        }
    }

    /// Starts one interactive exec session inside one Docker container.
    async fn exec_instance_stream(
        &self,
        container_id: &str,
        options: &RuntimeExecOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<RuntimeExecInput>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.exec_container_interactive(container_id, options, output_tx, input_rx)
            .await
    }

    /// Restarts one Docker container.
    async fn restart_instance(
        &self,
        container_id: &str,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        let seconds = timeout.map(|value| value.as_secs() as i64);
        debug!("Restarting container: {container_id} (timeout: {seconds:?}s)");
        let effective_seconds = Self::timeout_seconds_or_default(timeout, 10);

        self.run_unit_runtime_call(
            container_id,
            "Container restarted",
            self.docker.restart_container(
                container_id,
                Some(RestartContainerOptions {
                    t: Some(effective_seconds),
                    ..Default::default()
                }),
            ),
        )
        .await
    }

    /// Removes one Docker container.
    async fn remove_instance(
        &self,
        container_id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> RuntimeResult<()> {
        debug!(
            "Removing container: {container_id} (force: {force}, remove volumes: {remove_volumes})"
        );

        self.run_unit_runtime_call(
            container_id,
            "Container removed",
            self.docker.remove_container(
                container_id,
                Some(RemoveContainerOptions {
                    force,
                    v: remove_volumes,
                    link: false,
                }),
            ),
        )
        .await
    }

    /// Include checks during repair and mount discovery, but keep workload lookups isolated.
    async fn list_instances(&self, scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>> {
        let filters = match scope {
            RuntimeListScope::All => None,
            RuntimeListScope::Workloads | RuntimeListScope::WorkloadsAndChecks => Some(
                HashMap::from([("label".to_string(), vec![WORKLOAD_ID_LABEL.to_string()])]),
            ),
        };

        let options = ListContainersOptions {
            all: true,
            filters,
            ..Default::default()
        };

        let containers = self
            .docker
            .list_containers(Some(options))
            .await
            .map_err(|err| RuntimeError::backend(None, err.to_string()))?;

        let result = containers
            .into_iter()
            .filter(|container| {
                scope != RuntimeListScope::Workloads
                    || !container
                        .labels
                        .as_ref()
                        .is_some_and(super::is_sandbox_check)
            })
            .map(runtime_info_from_list_entry)
            .collect();

        Ok(result)
    }

    /// Returns inspect-level Docker metadata through the generic runtime info
    /// shape.
    async fn inspect_instance(&self, container_id: &str) -> RuntimeResult<RuntimeInfo> {
        trace!("Inspecting container: {container_id}");
        let inspect = self
            .run_runtime_call(
                container_id,
                self.docker
                    .inspect_container(container_id, Some(InspectContainerOptions { size: false })),
            )
            .await?;
        Ok(runtime_info_from_inspect(inspect))
    }

    /// Samples Docker's cumulative CPU and working-set memory for one container.
    async fn sample_instance_usage(&self, container_id: &str) -> RuntimeResult<RuntimeUsageSample> {
        let options = StatsOptionsBuilder::default()
            .stream(false)
            .one_shot(true)
            .build();
        let mut stream = self.docker.stats(container_id, Some(options));
        let stats = match stream.next().await {
            Some(Ok(stats)) => stats,
            Some(Err(err)) => return Err(classify_runtime_error(container_id, err)),
            None => {
                return Err(RuntimeError::OperationFailed(format!(
                    "docker stats returned no usage sample for container {container_id}"
                )));
            }
        };

        let cpu_usage_nanos = stats
            .cpu_stats
            .as_ref()
            .and_then(|stats| stats.cpu_usage.as_ref())
            .and_then(|usage| usage.total_usage)
            .unwrap_or(0);
        let memory_current_bytes = stats
            .memory_stats
            .as_ref()
            .map(docker_memory_current_bytes)
            .unwrap_or(0);
        let runtime_id = stats.id.unwrap_or_else(|| container_id.to_string());

        Ok(RuntimeUsageSample {
            runtime_id,
            boot_generation: None,
            sampled_at_unix_ms: current_unix_ms(),
            cpu_usage_nanos,
            memory_current_bytes,
            host_vmm: None,
        })
    }

    /// Reports whether one Docker image already exists locally.
    async fn image_present(&self, image: &str) -> RuntimeResult<bool> {
        trace!("Inspecting image: {image}");
        match self.docker.inspect_image(image).await {
            Ok(_) => Ok(true),
            Err(BollardError::DockerResponseServerError {
                status_code: 404, ..
            }) => Ok(false),
            Err(err) => Err(RuntimeError::backend(None, err.to_string())),
        }
    }

    /// Pulls with explicit workload credentials or the node's Docker login when none are supplied.
    async fn pull_image(
        &self,
        image: &str,
        registry_auth: Option<&RegistryAuth>,
    ) -> RuntimeResult<()> {
        debug!("Pulling image: {image}");

        let credentials = match registry_auth {
            Some(auth) => {
                auth.validate_image(image)?;
                Some(DockerCredentials::from(auth))
            }
            None => {
                let node_auth =
                    super::credentials::resolve(self.docker_config_path.as_deref(), image).await?;
                node_auth.as_ref().map(DockerCredentials::from)
            }
        };

        let options = Some(CreateImageOptions {
            from_image: Some(image.to_string()),
            ..Default::default()
        });

        let mut stream = self.docker.create_image(options, None, credentials);
        let mut last_updates: HashMap<Option<String>, PullProgressLogState> = HashMap::new();

        // Process the stream of updates
        while let Some(result) = stream.next().await {
            match result {
                Ok(update) => {
                    if Self::should_log_pull_update(&mut last_updates, &update)
                        && let Some(status) = Self::format_pull_status(&update)
                    {
                        debug!("Pull status: {status}");
                    }
                    if let Some(error) = update
                        .error_detail
                        .as_ref()
                        .and_then(|detail| detail.message.as_deref())
                    {
                        return Err(RuntimeError::OperationFailed(error.to_string()));
                    }
                }
                Err(err) => return Err(RuntimeError::backend(None, err.to_string())),
            }
        }

        info!("Image pulled: {image}");
        Ok(())
    }

    /// Streams Docker log frames while preserving stream identity and follow
    /// semantics.
    async fn stream_instance_logs(
        &self,
        container_id: &str,
        options: &RuntimeLogsOptions,
        logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        let options = options.normalized();
        let mut stream = self.docker.logs(
            container_id,
            Some(
                LogsOptionsBuilder::new()
                    .follow(options.follow)
                    .stdout(options.stdout)
                    .stderr(options.stderr)
                    .timestamps(options.timestamps)
                    .tail(&options.tail)
                    .build(),
            ),
        );

        while let Some(next) = stream.next().await {
            let frame = next.map_err(|err| classify_runtime_error(container_id, err))?;
            if logs_tx
                .send(runtime_log_frame_from_output(frame))
                .await
                .is_err()
            {
                return Ok(());
            }
        }

        Ok(())
    }

    /// Attaches to one Docker container and bridges both stdout and stderr
    /// output together with stdin input.
    async fn attach_instance(
        &self,
        container_id: &str,
        options: &RuntimeAttachOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        if options.tty {
            return self
                .attach_tty_container_raw(container_id, options, output_tx, input_rx)
                .await;
        }

        let mut builder = AttachContainerOptionsBuilder::new()
            .logs(options.logs)
            .stream(options.stream)
            .stdin(options.stdin)
            .stdout(options.stdout)
            .stderr(options.stderr);
        if let Some(detach_keys) = options.detach_keys.as_deref() {
            builder = builder.detach_keys(detach_keys);
        }

        self.ensure_container_running_for_stream(container_id)
            .await?;
        let AttachContainerResults {
            mut output,
            mut input,
        } = self
            .run_runtime_call(
                container_id,
                self.docker
                    .attach_container(container_id, Some(builder.build())),
            )
            .await?;

        self.bridge_attached_io(
            container_id,
            &mut output,
            &mut input,
            options,
            AttachBridgeIo {
                output_tx,
                input_rx,
                saw_output: false,
            },
        )
        .await
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            exec: true,
            interactive_exec: true,
            logs: true,
            attach: true,
            lifecycle_events: true,
        }
    }

    /// Refreshes optional helper support when Docker recovers without replacing its registration.
    async fn check_health(&self) -> RuntimeResult<()> {
        self.docker
            .ping()
            .await
            .map_err(|error| classify_runtime_error("docker", error))?;
        let helper = Self::find_sandbox_helper(&self.docker).await.ok();
        *self.nono_helper_host_path.write() = helper;

        Ok(())
    }

    /// Publishes only execution combinations that the current Docker helper can enforce.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        let mut contracts = vec![
            RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None),
            RuntimeSupportContract::new(
                ExecutionPlatform::Oci,
                IsolationMode::Standard,
                Some(DOCKER_STANDARD_PROFILE),
            ),
        ];
        if self.nono_helper_host_path.read().is_some() {
            contracts.extend([
                RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Sandboxed, None),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some(DOCKER_SANDBOXED_PROFILE),
                ),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some(DOCKER_NONO_PROFILE),
                ),
            ]);
        }

        let features = self
            .capabilities()
            .feature_flags()
            .into_iter()
            .chain(
                crate::runtime::support::OCI_EXECUTION_FEATURES
                    .iter()
                    .map(|value| (*value).to_string()),
            )
            .collect::<Vec<_>>();
        RuntimeSupportProfile::from_contracts(contracts.into_iter().map(|contract| {
            let sandboxed = contract.isolation_mode == IsolationMode::Sandboxed;
            contract.with_features(
                features
                    .iter()
                    .cloned()
                    .chain(sandboxed.then(|| "sandbox-policy".to_string()))
                    .chain(sandboxed.then(|| mantissa_sandbox_policy::SANDBOX_SESSION.to_owned())),
            )
        }))
    }

    /// Reports workload exits and lifecycle changes so their owners can reconcile them.
    async fn watch_runtime_events(&self, events: RuntimeEvents) -> RuntimeResult<()> {
        let mut filters: HashMap<String, Vec<String>> = HashMap::new();
        filters.insert("type".to_string(), vec!["container".to_string()]);
        let options = EventsOptions {
            since: None,
            until: None,
            filters: Some(filters),
        };

        let mut stream = self.docker.events(Some(options));
        while let Some(next) = stream.next().await {
            let event = next.map_err(|err| RuntimeError::backend(None, err.to_string()))?;
            if event.typ != Some(EventMessageTypeEnum::CONTAINER) {
                continue;
            }
            let Some(action) = event.action.as_deref() else {
                continue;
            };
            // Only forward lifecycle edges that materially change convergence
            // state. `kill` and `stop` can fire repeatedly while a stop is
            // already in progress and would amplify reconcile churn without
            // adding useful state information.
            if !matches!(action, "start" | "die" | "destroy" | "rename") {
                continue;
            }

            let Some(actor) = event.actor else {
                continue;
            };
            let Some(attributes) = actor.attributes else {
                continue;
            };
            if super::is_sandbox_check(&attributes)
                || !attributes
                    .get(WORKLOAD_ID_LABEL)
                    .is_some_and(|value| uuid::Uuid::parse_str(value).is_ok())
            {
                continue;
            }

            if let Some(handle) = actor.id
                && !events.changed(&handle)
            {
                return Ok(());
            }
        }

        Ok(())
    }
}

/// Builds the Docker `ExposedPorts` key list for one runtime port binding set.
fn exposed_port_keys(bindings: &[RuntimePortBinding]) -> Vec<String> {
    let mut keys: Vec<String> = bindings
        .iter()
        .map(|binding| {
            format!(
                "{}/{}",
                binding.target_port,
                binding.protocol.as_port_key_suffix()
            )
        })
        .collect();
    keys.sort();
    keys.dedup();
    keys
}

/// Returns Docker memory usage bytes after subtracting reclaimable inactive file cache.
fn docker_memory_current_bytes(stats: &ContainerMemoryStats) -> u64 {
    if let Some(usage) = stats.usage {
        return match docker_memory_inactive_file_bytes(stats) {
            Some(cache_bytes) if cache_bytes <= usage => usage - cache_bytes,
            _ => usage,
        };
    }

    stats.privateworkingset.or(stats.commitbytes).unwrap_or(0)
}

/// Returns the Linux inactive file cache counter Docker exposes through memory.stat.
fn docker_memory_inactive_file_bytes(stats: &ContainerMemoryStats) -> Option<u64> {
    let memory_stats = stats.stats.as_ref()?;
    memory_stats
        .get("inactive_file")
        .or_else(|| memory_stats.get("total_inactive_file"))
        .copied()
}

/// Builds Docker host port bindings keyed by `<container-port>/<protocol>`.
fn docker_port_bindings(
    bindings: &[RuntimePortBinding],
) -> HashMap<String, Option<Vec<PortBinding>>> {
    let mut map: HashMap<String, Option<Vec<PortBinding>>> = HashMap::new();
    for binding in bindings {
        let key = format!(
            "{}/{}",
            binding.target_port,
            binding.protocol.as_port_key_suffix()
        );
        let entries = map.entry(key).or_insert_with(|| Some(Vec::new()));
        if let Some(entries) = entries.as_mut() {
            entries.push(PortBinding {
                host_ip: Some(binding.host_ip.clone()),
                host_port: Some(binding.host_port.to_string()),
            });
        }
    }
    map
}

/// Returns the current unix timestamp in milliseconds for runtime usage samples.
fn current_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::types::RuntimePortProtocol;

    /// Builds Docker memory stats with Linux usage and memory.stat counters.
    fn linux_memory_stats(usage: u64, memory_stats: &[(&str, u64)]) -> ContainerMemoryStats {
        ContainerMemoryStats {
            usage: Some(usage),
            stats: Some(
                memory_stats
                    .iter()
                    .map(|(key, value)| ((*key).to_string(), *value))
                    .collect(),
            ),
            ..Default::default()
        }
    }

    /// Docker memory accounting should subtract cgroup v2 inactive file cache.
    #[test]
    fn docker_memory_current_bytes_subtracts_cgroup_v2_inactive_file() {
        let stats = linux_memory_stats(512, &[("inactive_file", 128)]);

        assert_eq!(docker_memory_current_bytes(&stats), 384);
    }

    /// Docker memory accounting should subtract cgroup v1 inactive file cache.
    #[test]
    fn docker_memory_current_bytes_subtracts_cgroup_v1_total_inactive_file() {
        let stats = linux_memory_stats(512, &[("total_inactive_file", 160)]);

        assert_eq!(docker_memory_current_bytes(&stats), 352);
    }

    /// Docker memory accounting should prefer cgroup v2 counters if both keys exist.
    #[test]
    fn docker_memory_current_bytes_prefers_cgroup_v2_inactive_file() {
        let stats =
            linux_memory_stats(512, &[("inactive_file", 128), ("total_inactive_file", 160)]);

        assert_eq!(docker_memory_current_bytes(&stats), 384);
    }

    /// Docker memory accounting should keep raw usage when cache data is missing.
    #[test]
    fn docker_memory_current_bytes_falls_back_to_linux_usage_without_cache() {
        let stats = linux_memory_stats(512, &[]);

        assert_eq!(docker_memory_current_bytes(&stats), 512);
    }

    /// Docker memory accounting should not under-report malformed cache counters.
    #[test]
    fn docker_memory_current_bytes_keeps_usage_when_cache_exceeds_usage() {
        let stats = linux_memory_stats(512, &[("inactive_file", 768)]);

        assert_eq!(docker_memory_current_bytes(&stats), 512);
    }

    /// Docker memory accounting should use Windows private working set before commit bytes.
    #[test]
    fn docker_memory_current_bytes_uses_windows_private_working_set() {
        let stats = ContainerMemoryStats {
            privateworkingset: Some(256),
            commitbytes: Some(512),
            ..Default::default()
        };

        assert_eq!(docker_memory_current_bytes(&stats), 256);
    }

    /// Docker memory accounting should use Windows commit bytes when needed.
    #[test]
    fn docker_memory_current_bytes_uses_windows_commit_bytes_fallback() {
        let stats = ContainerMemoryStats {
            commitbytes: Some(512),
            ..Default::default()
        };

        assert_eq!(docker_memory_current_bytes(&stats), 512);
    }

    /// Docker port helper output should expose unique target keys and bind static host ports.
    #[test]
    fn docker_port_helpers_encode_static_bindings() {
        let bindings = vec![
            RuntimePortBinding {
                target_port: 8080,
                host_port: 18080,
                host_ip: "127.0.0.1".to_string(),
                protocol: RuntimePortProtocol::Tcp,
            },
            RuntimePortBinding {
                target_port: 8080,
                host_port: 28080,
                host_ip: "127.0.0.1".to_string(),
                protocol: RuntimePortProtocol::Tcp,
            },
        ];

        assert_eq!(exposed_port_keys(&bindings), vec!["8080/tcp".to_string()]);
        let port_bindings = docker_port_bindings(&bindings);
        let entries = port_bindings
            .get("8080/tcp")
            .and_then(Option::as_ref)
            .expect("tcp binding entries");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(entries[0].host_port.as_deref(), Some("18080"));
        assert_eq!(entries[1].host_port.as_deref(), Some("28080"));
    }
}
