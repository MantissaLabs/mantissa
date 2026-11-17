use anyhow::anyhow;
use std::collections::HashMap;
use std::path::PathBuf;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::agents::types::{
    AGENT_ALLOW_NETWORK_ENV_VAR, AGENT_ALLOW_WRITE_ENV_VAR, AGENT_WORKDIR_ENV_VAR,
};
use crate::runtime::types::{
    ResourceLimits, RuntimeCreateRequest, RuntimeInstanceRef, RuntimeNetworkConfig,
    RuntimePortBinding, RuntimePortProtocol, RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode,
    RuntimeSandboxPathRule, RuntimeSandboxPolicy, RuntimeSupportContract,
};
use crate::workload::model::{
    ExecutionPlatform, IsolationMode, WorkloadEnvironmentVariable as TaskEnvironmentVariable,
    WorkloadOwner, WorkloadSecretFile, WorkloadVolumeMount as TaskVolumeMount,
};
use crate::workload::types::{WorkloadPortBinding, WorkloadPortProtocol, WorkloadRestartPolicy};

use super::secrets::ResolvedTaskSecrets;
use super::{
    WorkloadManager, instance_already_running, is_name_conflict, wrap_create_error,
    wrap_existing_inspect_error, wrap_start_error,
};

/// Shared launch inputs used by single-task and batch local startup paths.
pub(super) struct InstanceLaunchRequest<'a> {
    pub boot: Option<&'a std::sync::Arc<crate::images::PreparedBoot>>,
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
    pub gpu_count: u32,
    pub gpu_device_ids: &'a [String],
    pub truncate_gpu_device_ids: bool,
    pub restart_policy: Option<&'a WorkloadRestartPolicy>,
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
        if let (Some(explicit), Some(agent_policy)) = (
            request.sandbox_policy,
            build_runtime_sandbox_policy(request),
        ) {
            anyhow::ensure!(
                *explicit == agent_policy,
                "explicit agent policy conflicts with its declared tool permissions"
            );
        }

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
            let networks = self
                .plan_runtime_networks(
                    request.task_id,
                    request.instance_name,
                    request.networks,
                    request.owner.and_then(WorkloadOwner::as_service_replica),
                )
                .await?;
            self.launch_prepared_task_instance(request, networks, &selected)
                .await
        }
        .await;

        if result.is_err()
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
        let restart_policy = request.restart_policy.cloned();
        let resource_limits =
            ResourceLimits::from_requests(request.cpu_millis, request.memory_bytes);

        debug!(
            target: "task",
            task = %request.task_id,
            instance = %request.instance_name,
            networks = ?request.networks,
            "launching runtime instance with networks"
        );

        let dns_servers = self.resolve_dns_servers(request.networks).await?;
        let dns_servers = if dns_servers.is_empty() {
            None
        } else {
            Some(dns_servers)
        };

        let mut resolved = self
            .resolve_runtime_secrets(request.task_id, request.env, request.secret_files)
            .await?;
        let mut env_vars = if resolved.env.is_empty() {
            None
        } else {
            Some(resolved.env.clone())
        };
        let mut attachments = resolved.mounts.clone();
        let volume_mounts = self
            .resolve_runtime_volume_mounts(request.task_id, request.volume_mounts)
            .await?;
        attachments.extend(volume_mounts);

        let gpu_device_ids = if request.gpu_count > 0 {
            let mut ids = request.gpu_device_ids.to_vec();
            if ids.len() < request.gpu_count as usize {
                cleanup_launch_artifacts(request.task_id, &mut resolved, "insufficient gpus").await;
                return Err(anyhow!(
                    "task {} requested {} GPU(s) but only {} GPU device(s) were reserved",
                    request.task_name,
                    request.gpu_count,
                    ids.len()
                ));
            }
            if request.truncate_gpu_device_ids && ids.len() > request.gpu_count as usize {
                ids.truncate(request.gpu_count as usize);
            }
            Some(ids)
        } else {
            None
        };

        if let Some(device_ids) = gpu_device_ids.as_ref() {
            if let Err(err) = self.ensure_gpu_runtime_ready(device_ids).await {
                cleanup_launch_artifacts(request.task_id, &mut resolved, "gpu runtime check").await;
                return Err(err);
            }
            super::append_nvidia_visible_devices(&mut env_vars, device_ids);
        }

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
        if let Some(profile) = request
            .isolation_profile
            .filter(|value| !value.trim().is_empty())
        {
            labels.insert(
                "mantissa.isolation_profile".to_string(),
                profile.trim().to_string(),
            );
        }
        let create_request = RuntimeCreateRequest {
            boot: request.boot.cloned(),
            launch: Some(crate::runtime::records::RuntimeLaunchIdentity {
                workload_id: request.task_id,
                task_epoch: request.task_epoch,
                attempt: request.launch_attempt,
                slot_ids: request.slot_ids.to_vec(),
            }),
            name: request.instance_name.to_string(),
            image: request.image.clone(),
            execution_platform: request.execution_platform,
            isolation_mode: request.isolation_mode,
            isolation_profile: request.isolation_profile.map(str::to_string),
            required_features: request.required_features.to_vec(),
            sandbox_policy: request
                .sandbox_policy
                .cloned()
                .or_else(|| build_runtime_sandbox_policy(request)),
            labels: Some(labels),
            command: if request.command.is_empty() {
                None
            } else {
                Some(request.command.to_vec())
            },
            tty: request.tty,
            // Keep stdin open so later `tasks attach` sessions can forward input into shells and
            // other interactive entrypoints after the runtime instance has already been started.
            open_stdin: request.execution_platform == ExecutionPlatform::Oci,
            env_vars,
            ports: request
                .ports
                .iter()
                .map(runtime_port_binding_from_workload)
                .collect(),
            attachments,
            restart_policy,
            resource_limits,
            reservation: request
                .execution_assignment
                .map(|assignment| assignment.resources),
            dns_servers,
            gpu_device_ids,
            networks: networks.clone(),
        };
        let retry_create_request = create_request.clone();
        let instance_id = match selected_runtime.create_instance(create_request).await {
            Ok(id) => id,
            Err(err) => {
                if is_name_conflict(&err) {
                    match selected_runtime
                        .find_instance_by_name(request.instance_name)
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
                                    cleanup_launch_artifacts(
                                        request.task_id,
                                        &mut resolved,
                                        "create retry failed",
                                    )
                                    .await;
                                    return Err(wrap_create_error(request.task_name, retry_err));
                                }
                            }
                        }
                        Err(inspect_err) => {
                            cleanup_launch_artifacts(
                                request.task_id,
                                &mut resolved,
                                "inspect existing after name conflict",
                            )
                            .await;
                            return Err(wrap_existing_inspect_error(
                                request.task_name,
                                inspect_err,
                            ));
                        }
                    }
                } else {
                    cleanup_launch_artifacts(request.task_id, &mut resolved, "create failed").await;
                    return Err(wrap_create_error(request.task_name, err));
                }
            }
        };

        let startup = async {
            if request.execution_platform == ExecutionPlatform::MicroVm {
                self.validate_microvm_slot_ownership(request).await?;
            }

            match self
                .runtime
                .runtime_set
                .prepare_instance(&instance_id)
                .await
            {
                Ok(()) => {}
                Err(error) if instance_already_running(&error) => {}
                Err(error) => return Err(wrap_start_error(request.task_name, error)),
            }

            self.apply_runtime_networks(request.task_id, &instance_id, &networks)
                .await?;
            self.runtime
                .runtime_set
                .start_instance(&instance_id)
                .await
                .map_err(|error| wrap_start_error(request.task_name, error))
        }
        .await;

        if let Err(error) = startup {
            self.rollback_instance_launch(&instance_id, "runtime startup stage failed")
                .await;
            cleanup_launch_artifacts(request.task_id, &mut resolved, "runtime startup failed")
                .await;
            return Err(error);
        }

        Ok(instance_id)
    }

    /// Waits for older slot releases, then checks the committed reservation before a VMM can run.
    /// Later releases see the new runtime record and retain its slots until cleanup completes.
    async fn validate_microvm_slot_ownership(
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

        Ok(())
    }
}

/// Builds the runtime-enforced sandbox policy for one launch request when the owner needs it.
fn build_runtime_sandbox_policy(
    request: &InstanceLaunchRequest<'_>,
) -> Option<RuntimeSandboxPolicy> {
    if request.execution_platform != ExecutionPlatform::Oci
        || request.isolation_mode != IsolationMode::Sandboxed
        || !matches!(request.owner, Some(WorkloadOwner::AgentRun(_)))
    {
        return None;
    }

    Some(build_agent_runtime_sandbox_policy(
        request.env,
        request.secret_files,
        request.volume_mounts,
    ))
}

/// Translates persisted agent policy hints into the concrete runtime sandbox contract.
fn build_agent_runtime_sandbox_policy(
    env: &[TaskEnvironmentVariable],
    secret_files: &[WorkloadSecretFile],
    volume_mounts: &[TaskVolumeMount],
) -> RuntimeSandboxPolicy {
    let allow_network = lookup_agent_bool_env(env, AGENT_ALLOW_NETWORK_ENV_VAR);
    let allow_write = lookup_agent_bool_env(env, AGENT_ALLOW_WRITE_ENV_VAR);
    let working_directory = lookup_agent_path_env(env, AGENT_WORKDIR_ENV_VAR);
    let mut filesystem = Vec::new();

    for mount in volume_mounts {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::directory(
                mount.target.clone(),
                sandbox_access_for_mount(mount.read_only, allow_write),
            ),
        );
    }

    for secret in secret_files {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::file(secret.path.clone(), RuntimeSandboxAccessMode::Read),
        );
    }

    if allow_write {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::directory("/tmp", RuntimeSandboxAccessMode::ReadWrite),
        );
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::directory("/var/tmp", RuntimeSandboxAccessMode::ReadWrite),
        );
    }

    if let Some(path) = working_directory.as_ref() {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::directory(
                path.clone(),
                if allow_write {
                    RuntimeSandboxAccessMode::ReadWrite
                } else {
                    RuntimeSandboxAccessMode::Read
                },
            ),
        );
    }

    RuntimeSandboxPolicy {
        working_directory,
        filesystem,
        network: if allow_network {
            RuntimeSandboxNetworkMode::AllowAll
        } else {
            RuntimeSandboxNetworkMode::Blocked
        },
    }
}

/// Returns the effective access mode one mounted path should receive under the sandbox.
fn sandbox_access_for_mount(read_only: bool, allow_write: bool) -> RuntimeSandboxAccessMode {
    if read_only || !allow_write {
        RuntimeSandboxAccessMode::Read
    } else {
        RuntimeSandboxAccessMode::ReadWrite
    }
}

/// Looks up one agent boolean env var from the execution template using Mantissa semantics.
fn lookup_agent_bool_env(env: &[TaskEnvironmentVariable], name: &str) -> bool {
    lookup_agent_env(env, name)
        .map(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or(false)
}

/// Looks up one agent path env var from the execution template after trimming empty values.
fn lookup_agent_path_env(env: &[TaskEnvironmentVariable], name: &str) -> Option<PathBuf> {
    lookup_agent_env(env, name).map(PathBuf::from)
}

/// Returns the last literal env value declared for one agent runtime hint.
fn lookup_agent_env<'a>(env: &'a [TaskEnvironmentVariable], name: &str) -> Option<&'a str> {
    env.iter()
        .rev()
        .find(|entry| entry.name == name)
        .and_then(|entry| entry.value.as_deref())
        .map(str::trim)
        .filter(|value| !value.is_empty())
}

/// Adds one path rule to the sandbox policy, widening exact duplicates instead of repeating them.
fn add_or_widen_sandbox_rule(
    filesystem: &mut Vec<RuntimeSandboxPathRule>,
    candidate: RuntimeSandboxPathRule,
) {
    if let Some(existing) = filesystem
        .iter_mut()
        .find(|rule| rule.kind == candidate.kind && rule.path == candidate.path)
    {
        existing.access = widen_sandbox_access(existing.access, candidate.access);
        return;
    }

    filesystem.push(candidate);
}

/// Collapses two access modes so the resulting rule preserves the broadest required permission.
fn widen_sandbox_access(
    current: RuntimeSandboxAccessMode,
    candidate: RuntimeSandboxAccessMode,
) -> RuntimeSandboxAccessMode {
    use RuntimeSandboxAccessMode::{Read, ReadWrite, Write};

    match (current, candidate) {
        (ReadWrite, _) | (_, ReadWrite) => ReadWrite,
        (Read, Write) | (Write, Read) => ReadWrite,
        (Write, Write) => Write,
        _ => Read,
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

/// Removes staged secret artifacts produced during one failed launch attempt.
async fn cleanup_launch_artifacts(task_id: Uuid, resolved: &mut ResolvedTaskSecrets, phase: &str) {
    if let Some(artifacts) = resolved.artifacts.take()
        && let Err(clean_err) = artifacts.cleanup().await
    {
        warn!(
            target: "task",
            task = %task_id,
            phase,
            "failed to cleanup staged secrets after launch failure: {clean_err}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::model::{WorkloadSecretReference, WorkloadVolumeMount};

    #[test]
    fn agent_runtime_sandbox_policy_downscopes_rw_mounts_without_write_access() {
        let policy = build_agent_runtime_sandbox_policy(
            &[
                TaskEnvironmentVariable {
                    name: AGENT_ALLOW_NETWORK_ENV_VAR.to_string(),
                    value: Some("false".to_string()),
                    secret: None,
                },
                TaskEnvironmentVariable {
                    name: AGENT_ALLOW_WRITE_ENV_VAR.to_string(),
                    value: Some("false".to_string()),
                    secret: None,
                },
                TaskEnvironmentVariable {
                    name: AGENT_WORKDIR_ENV_VAR.to_string(),
                    value: Some("/workspace".to_string()),
                    secret: None,
                },
            ],
            &[WorkloadSecretFile {
                path: "/run/secrets/token".to_string(),
                secret: WorkloadSecretReference {
                    name: "token".to_string(),
                    version_id: None,
                },
                mode: None,
                ownership: crate::volumes::types::FilesystemOwnership::Daemon,
                path_env_name: None,
            }],
            &[
                WorkloadVolumeMount {
                    volume_id: Uuid::new_v4(),
                    volume_name: "workspace".to_string(),
                    target: "/workspace".to_string(),
                    read_only: false,
                },
                WorkloadVolumeMount {
                    volume_id: Uuid::new_v4(),
                    volume_name: "cache".to_string(),
                    target: "/cache".to_string(),
                    read_only: true,
                },
            ],
        );

        assert_eq!(policy.network, RuntimeSandboxNetworkMode::Blocked);
        assert_eq!(policy.working_directory, Some(PathBuf::from("/workspace")));
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/workspace")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::Directory
                && rule.access == RuntimeSandboxAccessMode::Read
        }));
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/cache")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::Directory
                && rule.access == RuntimeSandboxAccessMode::Read
        }));
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/run/secrets/token")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::File
                && rule.access == RuntimeSandboxAccessMode::Read
        }));
        assert!(!policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/tmp")
                && rule.access == RuntimeSandboxAccessMode::ReadWrite
        }));
    }

    #[test]
    fn agent_runtime_sandbox_policy_enables_workdir_and_temp_writes() {
        let policy = build_agent_runtime_sandbox_policy(
            &[
                TaskEnvironmentVariable {
                    name: AGENT_ALLOW_NETWORK_ENV_VAR.to_string(),
                    value: Some("true".to_string()),
                    secret: None,
                },
                TaskEnvironmentVariable {
                    name: AGENT_ALLOW_WRITE_ENV_VAR.to_string(),
                    value: Some("true".to_string()),
                    secret: None,
                },
                TaskEnvironmentVariable {
                    name: AGENT_WORKDIR_ENV_VAR.to_string(),
                    value: Some("/workspace".to_string()),
                    secret: None,
                },
            ],
            &[],
            &[],
        );

        assert_eq!(policy.network, RuntimeSandboxNetworkMode::AllowAll);
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/workspace")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::Directory
                && rule.access == RuntimeSandboxAccessMode::ReadWrite
        }));
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/tmp")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::Directory
                && rule.access == RuntimeSandboxAccessMode::ReadWrite
        }));
        assert!(policy.filesystem.iter().any(|rule| {
            rule.path == std::path::Path::new("/var/tmp")
                && rule.kind == crate::runtime::types::RuntimeSandboxPathKind::Directory
                && rule.access == RuntimeSandboxAccessMode::ReadWrite
        }));
    }
}
