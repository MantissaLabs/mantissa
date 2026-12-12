//! Docker-to-runtime translation helpers.
//!
//! These helpers isolate the Bollard-specific wire shapes from the generic
//! runtime metadata used by the rest of the scheduler.

use crate::runtime::registry_auth::RegistryAuth;
use bollard::auth::DockerCredentials;
use bollard::container::LogOutput;
use bollard::errors::Error as BollardError;
use bollard::service::{ContainerInspectResponse, MountPoint};

use crate::runtime::types::{
    RuntimeConfigInfo, RuntimeError, RuntimeInfo, RuntimeLogFrame, RuntimeLogStream, RuntimeMount,
    RuntimeNetworkEndpoint, RuntimeStateInfo,
};

/// Converts Docker mount records into the runtime-neutral host and container paths.
fn runtime_mounts(mounts: Option<Vec<MountPoint>>) -> Vec<RuntimeMount> {
    mounts
        .unwrap_or_default()
        .into_iter()
        .filter_map(|mount| {
            let source = mount.source?;
            Some(RuntimeMount {
                source,
                destination: mount.destination.unwrap_or_default(),
            })
        })
        .collect()
}

/// Converts one Docker attach or log frame into the runtime-neutral output
/// stream used by higher layers.
pub(super) fn runtime_log_frame_from_output(output: LogOutput) -> RuntimeLogFrame {
    match output {
        LogOutput::StdErr { message } => RuntimeLogFrame {
            stream: RuntimeLogStream::StdErr,
            message: message.to_vec(),
        },
        LogOutput::StdOut { message } => RuntimeLogFrame {
            stream: RuntimeLogStream::StdOut,
            message: message.to_vec(),
        },
        LogOutput::StdIn { message } | LogOutput::Console { message } => RuntimeLogFrame {
            stream: RuntimeLogStream::Console,
            message: message.to_vec(),
        },
    }
}

/// Normalizes low-level Docker API errors into stable runtime error variants.
pub(super) fn classify_runtime_error(runtime_id: &str, err: BollardError) -> RuntimeError {
    match &err {
        BollardError::DockerResponseServerError { status_code, .. } if *status_code == 404 => {
            RuntimeError::NotFound(runtime_id.to_string())
        }
        BollardError::DockerResponseServerError {
            status_code,
            message,
        } => RuntimeError::backend(Some(*status_code), format!("docker api error: {message}")),
        _ => RuntimeError::backend(None, format!("docker api error: {err}")),
    }
}

/// Converts one inspect response into the generic runtime info shape used
/// outside the backend.
pub(super) fn runtime_info_from_inspect(inspect: ContainerInspectResponse) -> RuntimeInfo {
    let mounts = runtime_mounts(inspect.mounts);
    let image = inspect
        .config
        .as_ref()
        .and_then(|config| config.image.clone())
        .unwrap_or_default();
    let tty = inspect.config.as_ref().and_then(|config| config.tty);
    let labels = inspect
        .config
        .as_ref()
        .and_then(|config| config.labels.clone())
        .unwrap_or_default();
    let raw_status = inspect
        .state
        .as_ref()
        .and_then(|state| state.status.as_ref())
        .map(|status| status.to_string());
    let running = inspect.state.as_ref().and_then(|state| state.running);
    let pid = inspect.state.as_ref().and_then(|state| state.pid);
    let exit_code = inspect
        .state
        .as_ref()
        .and_then(|state| state.exit_code)
        .and_then(|value| i32::try_from(value).ok());
    let error = inspect.state.as_ref().and_then(|state| state.error.clone());
    let network_endpoints = inspect
        .network_settings
        .as_ref()
        .and_then(|settings| settings.networks.as_ref())
        .map(|networks| {
            networks
                .iter()
                .map(|(name, endpoint)| RuntimeNetworkEndpoint {
                    name: name.clone(),
                    ip_address: endpoint.ip_address.clone(),
                })
                .collect()
        })
        .unwrap_or_default();

    RuntimeInfo {
        id: inspect.id.unwrap_or_default(),
        name: inspect
            .name
            .unwrap_or_default()
            .trim_start_matches('/')
            .to_string(),
        image,
        labels,
        status: raw_status.clone().unwrap_or_default(),
        state: RuntimeStateInfo {
            raw_status,
            running,
            pid,
            exit_code,
            error,
        },
        // Docker inspect exposes an RFC3339 timestamp string here, while the
        // generic runtime metadata keeps the sortable creation field in the
        // list and inventory path only.
        created: 0,
        config: RuntimeConfigInfo {
            tty,
            image_owner: None,
        },
        network_endpoints,
        mounts,
        block_volume_ids: Vec::new(),
    }
}

/// Converts one Docker list response entry into the generic runtime info
/// shape.
pub(super) fn runtime_info_from_list_entry(
    entry: bollard::models::ContainerSummary,
) -> RuntimeInfo {
    let mounts = runtime_mounts(entry.mounts);
    let id = entry.id.unwrap_or_default();
    let name = entry
        .names
        .unwrap_or_default()
        .first()
        .cloned()
        .unwrap_or_default()
        .trim_start_matches('/')
        .to_string();
    let image = entry.image.unwrap_or_default();
    let labels = entry.labels.unwrap_or_default();
    let status = entry.status.unwrap_or_default();
    let raw_status = entry.state.map(|value| value.to_string());
    let running = raw_status.as_deref().map(|state| state == "running");
    let created = entry.created.unwrap_or_default();

    RuntimeInfo {
        id,
        name,
        image,
        labels,
        status,
        state: RuntimeStateInfo {
            raw_status,
            running,
            ..Default::default()
        },
        created,
        mounts,
        ..Default::default()
    }
}

/// Converts granted host paths only at Docker's API boundary.
/// Block devices require a backend-specific attachment path and cannot become bind strings.
pub(super) fn docker_bind_mounts(
    attachments: &[crate::runtime::records::RuntimeAttachment],
) -> crate::runtime::types::RuntimeResult<Option<Vec<String>>> {
    use crate::runtime::records::RuntimeAttachmentSource;
    use crate::runtime::types::RuntimeError;

    if attachments.is_empty() {
        return Ok(None);
    }

    let mut binds = Vec::with_capacity(attachments.len());
    for attachment in attachments {
        let RuntimeAttachmentSource::HostPath(source) = &attachment.source else {
            return Err(RuntimeError::OperationFailed(
                "Docker cannot bind a raw block attachment".into(),
            ));
        };
        let source = source.to_str().ok_or_else(|| {
            RuntimeError::OperationFailed("Docker attachment path is not UTF-8".into())
        })?;
        let target = attachment.target.to_str().ok_or_else(|| {
            RuntimeError::OperationFailed("Docker attachment target is not UTF-8".into())
        })?;
        if !std::path::Path::new(source).is_absolute()
            || !attachment.target.is_absolute()
            || source.contains([':', '\0'])
            || target.contains([':', '\0'])
        {
            return Err(RuntimeError::OperationFailed(
                "Docker attachment paths must be absolute and cannot contain colons or NUL bytes"
                    .into(),
            ));
        }

        let access = if attachment.read_only { "ro" } else { "rw" };
        binds.push(format!("{source}:{target}:{access}"));
    }

    Ok(Some(binds))
}

/// Converts application limits at the Docker boundary, leaving scheduler overhead out of cgroups.
pub(super) fn apply_resource_limits(
    host_config: &mut bollard::models::HostConfig,
    resource_limits: &crate::runtime::types::ResourceLimits,
) -> crate::runtime::types::RuntimeResult<()> {
    if let Some(memory) = resource_limits.memory_bytes {
        host_config.memory =
            Some(i64::try_from(memory).map_err(|_| {
                RuntimeError::OperationFailed("Docker memory limit overflow".into())
            })?);
        host_config.memory_swap = Some(-1);
    }

    if let Some(cpu_millis) = resource_limits.cpu_millis {
        host_config.nano_cpus = Some(
            cpu_millis
                .checked_mul(1_000_000)
                .and_then(|value| i64::try_from(value).ok())
                .ok_or_else(|| RuntimeError::OperationFailed("Docker CPU limit overflow".into()))?,
        );
        host_config.cpu_shares =
            Some(((u128::from(cpu_millis) * 1024 / 1000).clamp(2, 262_144)) as i64);
    }

    Ok(())
}

impl From<&RegistryAuth> for DockerCredentials {
    /// Converts shared credentials only at the Docker API boundary.
    fn from(auth: &RegistryAuth) -> Self {
        Self {
            username: auth.username.clone(),
            password: auth.password.clone(),
            serveraddress: Some(auth.registry.clone()),
            identitytoken: auth.identity_token.clone(),
            registrytoken: auth.registry_token.clone(),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Shared milliunits become Docker quotas without charging runtime allowances to the app.
    #[test]
    fn docker_limits_use_application_units_and_check_overflow() {
        use crate::runtime::types::ResourceLimits;

        let mut config = bollard::models::HostConfig::default();
        let limits = ResourceLimits::from_requests(250, 128 * 1024 * 1024);
        apply_resource_limits(&mut config, &limits).expect("convert application limits");

        assert_eq!(config.nano_cpus, Some(250_000_000));
        assert_eq!(config.cpu_shares, Some(256));
        assert_eq!(config.memory, Some(128 * 1024 * 1024));
        assert!(
            apply_resource_limits(
                &mut config,
                &ResourceLimits {
                    cpu_millis: Some(u64::MAX),
                    memory_bytes: None
                }
            )
            .is_err()
        );
        assert!(
            apply_resource_limits(
                &mut config,
                &ResourceLimits {
                    cpu_millis: None,
                    memory_bytes: Some(u64::MAX)
                }
            )
            .is_err()
        );
    }

    /// Typed attachment paths cannot inject Docker bind options or pass raw block devices.
    #[test]
    fn docker_bind_conversion_rejects_ambiguous_paths_and_block_devices() {
        use crate::runtime::records::{RuntimeAttachment, RuntimeAttachmentSource};

        let mut attachment = RuntimeAttachment {
            id: uuid::Uuid::new_v4(),
            source: RuntimeAttachmentSource::HostPath("/host/data".into()),
            target: "/data".into(),
            read_only: true,
        };

        assert_eq!(
            docker_bind_mounts(&[attachment.clone()]).expect("convert host path"),
            Some(vec!["/host/data:/data:ro".into()])
        );

        attachment.target = "/data:rw".into();

        assert!(
            docker_bind_mounts(&[attachment.clone()]).is_err(),
            "guest target must not inject Docker bind options"
        );

        attachment.target = "/data".into();
        attachment.source = RuntimeAttachmentSource::BlockDevice("/dev/ublkb0".into());

        assert!(
            docker_bind_mounts(&[attachment]).is_err(),
            "Docker must not receive a raw guest block attachment"
        );
    }

    #[test]
    fn docker_mount_paths_are_kept_in_runtime_info() {
        let mounts = runtime_mounts(Some(vec![MountPoint {
            source: Some("/var/lib/mantissa/volume-mounts/data".to_string()),
            destination: Some("/data".to_string()),
            ..Default::default()
        }]));

        assert_eq!(
            mounts,
            vec![RuntimeMount {
                source: "/var/lib/mantissa/volume-mounts/data".to_string(),
                destination: "/data".to_string(),
            }]
        );
    }
}
