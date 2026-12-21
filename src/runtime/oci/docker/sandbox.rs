//! Docker-side helper wiring for sandboxed Docker launches.
//!
//! This module stays on the Mantissa side of the boundary. It never applies
//! `nono` directly. Instead, it resolves the host sandbox-helper path,
//! rewrites Docker create and exec requests to enter through that helper, and
//! persists the serialized sandbox policy on the container so later
//! `docker exec` calls can use the same kernel policy.

use std::collections::HashMap;
use std::env;
use std::path::{Path, PathBuf};

use bollard::models::{ContainerCreateBody, HealthConfig};
use bollard::query_parameters::InspectContainerOptions;

use mantissa_sandbox_policy::{
    MANTISSA_SANDBOX_HELPER_BINARY_NAME, MANTISSA_SANDBOX_HELPER_HOST_ENV_VAR,
    MANTISSA_SANDBOX_HELPER_PATH, MANTISSA_SANDBOX_POLICY_ENV_VAR,
};

use crate::runtime::types::{RuntimeError, RuntimeResult, RuntimeSandboxPolicy};

use super::{DockerRuntimeBackend, MANTISSA_SANDBOX_ENABLED_LABEL};

/// Fully prepared Docker exec settings after optional `nono` helper injection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PreparedSandboxedExec {
    pub(super) command: Vec<String>,
    pub(super) env_vars: Option<Vec<String>>,
    pub(super) working_dir: Option<String>,
}

/// Container-local metadata needed to route later exec calls back through the helper.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SandboxedContainerMetadata {
    pub(super) encoded_policy: String,
    pub(super) working_dir: Option<String>,
}

impl DockerRuntimeBackend {
    /// Resolves the host-side helper binary path from explicit overrides or nearby binaries.
    pub(super) fn resolve_nono_helper_host_path() -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(path) = env::var(MANTISSA_SANDBOX_HELPER_HOST_ENV_VAR) {
            candidates.push(PathBuf::from(path));
        }

        if let Ok(current_exe) = env::current_exe() {
            candidates.push(current_exe.with_file_name(MANTISSA_SANDBOX_HELPER_BINARY_NAME));
            if let Some(parent) = current_exe.parent() {
                candidates.push(parent.join(MANTISSA_SANDBOX_HELPER_BINARY_NAME));
                if parent.file_name().and_then(|value| value.to_str()) == Some("deps")
                    && let Some(grandparent) = parent.parent()
                {
                    candidates.push(grandparent.join(MANTISSA_SANDBOX_HELPER_BINARY_NAME));
                }
            }
        }

        candidates
            .into_iter()
            .find_map(Self::canonical_nono_helper_path)
    }

    /// Wraps the workload command and saves the effective policy in Docker
    /// so later exec commands inherit the same permissions after a restart.
    pub(super) async fn prepare_sandboxed_create(
        &self,
        config: &mut ContainerCreateBody,
        image_entrypoint: Option<&str>,
        policy: &RuntimeSandboxPolicy,
    ) -> RuntimeResult<()> {
        let helper_path = self.ensure_nono_helper_host_path()?;
        let command = match image_entrypoint {
            Some(image) => {
                self.resolve_effective_sandbox_command(image, config.cmd.as_deref())
                    .await?
            }
            None => config
                .cmd
                .take()
                .ok_or_else(|| RuntimeError::OperationFailed("missing sandbox command".into()))?,
        };

        let encoded_policy = policy
            .encode_env_value()
            .map_err(|err| RuntimeError::OperationFailed(err.to_string()))?;
        set_policy(config.env.get_or_insert_default(), encoded_policy);
        config
            .labels
            .get_or_insert_default()
            .insert(MANTISSA_SANDBOX_ENABLED_LABEL.into(), "true".into());

        let mounts = config
            .host_config
            .get_or_insert_default()
            .binds
            .get_or_insert_default();
        bind_helper(mounts, &helper_path)?;

        // Docker runs image health checks independently of the entrypoint.
        // Such commands would run without the helper's sandbox policy.
        config.healthcheck = Some(HealthConfig {
            test: Some(vec!["NONE".into()]),
            ..Default::default()
        });
        config.entrypoint = Some(vec![MANTISSA_SANDBOX_HELPER_PATH.into()]);
        config.cmd = Some(command);

        Ok(())
    }

    /// Reads the container's sandbox marker so exec preserves its policy after inventory adoption.
    pub(super) async fn prepare_sandboxed_exec(
        &self,
        container_id: &str,
        command: &[String],
    ) -> RuntimeResult<PreparedSandboxedExec> {
        let Some(metadata) = self
            .inspect_sandboxed_container_metadata(container_id)
            .await?
        else {
            return Ok(PreparedSandboxedExec {
                command: command.to_vec(),
                env_vars: None,
                working_dir: None,
            });
        };

        let mut wrapped_command = Vec::with_capacity(command.len() + 2);
        wrapped_command.push(MANTISSA_SANDBOX_HELPER_PATH.to_string());
        wrapped_command.push("--".to_string());
        wrapped_command.extend_from_slice(command);

        Ok(PreparedSandboxedExec {
            command: wrapped_command,
            env_vars: Some(vec![format!(
                "{MANTISSA_SANDBOX_POLICY_ENV_VAR}={}",
                metadata.encoded_policy
            )]),
            working_dir: metadata.working_dir,
        })
    }

    /// Returns the helper bind mount source path or a clear operator-facing error when it is missing.
    fn ensure_nono_helper_host_path(&self) -> RuntimeResult<PathBuf> {
        self.nono_helper_host_path.read().clone().ok_or_else(|| {
            RuntimeError::OperationFailed(format!(
                "sandboxed docker backend requires helper binary {}; set {} or place it next to the mantissa executable",
                MANTISSA_SANDBOX_HELPER_BINARY_NAME,
                MANTISSA_SANDBOX_HELPER_HOST_ENV_VAR
            ))
        })
    }

    /// Preserves Docker's entrypoint and command rules when inserting the sandbox helper.
    async fn resolve_effective_sandbox_command(
        &self,
        image: &str,
        requested_command: Option<&[String]>,
    ) -> RuntimeResult<Vec<String>> {
        let inspect = self
            .docker
            .inspect_image(image)
            .await
            .map_err(|err| RuntimeError::backend(None, err.to_string()))?;
        let config = inspect.config.unwrap_or_default();

        resolve_effective_sandbox_command_parts(
            image,
            config.entrypoint.as_deref(),
            config.cmd.as_deref(),
            requested_command,
        )
    }

    /// Inspects one container and extracts the persisted helper metadata needed for later exec calls.
    async fn inspect_sandboxed_container_metadata(
        &self,
        container_id: &str,
    ) -> RuntimeResult<Option<SandboxedContainerMetadata>> {
        let inspect = self
            .run_runtime_call(
                container_id,
                self.docker
                    .inspect_container(container_id, Some(InspectContainerOptions { size: false })),
            )
            .await?;
        let Some(config) = inspect.config.as_ref() else {
            return Ok(None);
        };

        parse_sandboxed_container_metadata(
            config.labels.as_ref(),
            config.env.as_deref(),
            config.working_dir.as_deref(),
        )
    }

    /// Canonicalizes one helper path candidate and rejects missing or non-file results.
    fn canonical_nono_helper_path(path: PathBuf) -> Option<PathBuf> {
        let canonical = path.canonicalize().ok()?;
        canonical.is_file().then_some(canonical)
    }
}

/// Resolves the final target command the helper must `exec` once Docker has started it.
pub(super) fn resolve_effective_sandbox_command_parts(
    image: &str,
    image_entrypoint: Option<&[String]>,
    image_cmd: Option<&[String]>,
    requested_command: Option<&[String]>,
) -> RuntimeResult<Vec<String>> {
    let mut effective = collect_non_empty_command_parts(image_entrypoint);
    if let Some(command) = requested_command.filter(|value| !value.is_empty()) {
        effective.extend(command.iter().cloned());
    } else {
        effective.extend(collect_non_empty_command_parts(image_cmd));
    }

    if effective.is_empty() {
        return Err(RuntimeError::OperationFailed(format!(
            "sandboxed docker workload image {image} does not resolve to a runnable command"
        )));
    }

    Ok(effective)
}

/// Parses one container config into the helper metadata needed for later exec wrapping.
pub(super) fn parse_sandboxed_container_metadata(
    labels: Option<&HashMap<String, String>>,
    env_vars: Option<&[String]>,
    working_dir: Option<&str>,
) -> RuntimeResult<Option<SandboxedContainerMetadata>> {
    if labels
        .and_then(|entries| entries.get(MANTISSA_SANDBOX_ENABLED_LABEL))
        .map(String::as_str)
        != Some("true")
    {
        return Ok(None);
    }

    let Some(encoded_policy) = find_env_var(env_vars, MANTISSA_SANDBOX_POLICY_ENV_VAR) else {
        return Err(RuntimeError::OperationFailed(format!(
            "sandboxed container is missing {} in its persisted environment",
            MANTISSA_SANDBOX_POLICY_ENV_VAR
        )));
    };

    Ok(Some(SandboxedContainerMetadata {
        encoded_policy,
        working_dir: normalize_optional_text(working_dir),
    }))
}

/// Collects non-empty command parts so image defaults with `[""]` reset markers do not leak through.
fn collect_non_empty_command_parts(parts: Option<&[String]>) -> Vec<String> {
    parts
        .into_iter()
        .flatten()
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .collect()
}

/// Keep one trusted policy even when a caller repeats the reserved variable.
fn set_policy(env: &mut Vec<String>, encoded: String) {
    env.retain(|entry| entry.split('=').next() != Some(MANTISSA_SANDBOX_POLICY_ENV_VAR));
    env.push(format!("{MANTISSA_SANDBOX_POLICY_ENV_VAR}={encoded}"));
}

/// Reserves the helper path so a workload mount cannot replace the sandbox launcher.
fn bind_helper(mounts: &mut Vec<String>, host_path: &Path) -> RuntimeResult<()> {
    if mounts
        .iter()
        .any(|mount| mount.split(':').nth(1) == Some(MANTISSA_SANDBOX_HELPER_PATH))
    {
        return Err(RuntimeError::OperationFailed(format!(
            "sandbox helper mount path {MANTISSA_SANDBOX_HELPER_PATH} is reserved"
        )));
    }

    mounts.push(format!(
        "{}:{MANTISSA_SANDBOX_HELPER_PATH}:ro",
        host_path.display()
    ));
    Ok(())
}

/// Returns the value of one `NAME=value` environment entry when present.
fn find_env_var(env_vars: Option<&[String]>, name: &str) -> Option<String> {
    let prefix = format!("{name}=");
    env_vars?
        .iter()
        .find_map(|entry| entry.strip_prefix(&prefix).map(str::to_string))
}

/// Normalizes one optional string by trimming and dropping empty values.
fn normalize_optional_text(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    (!value.is_empty()).then(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A declared mount must not replace the helper that enforces the policy.
    #[test]
    fn sandbox_rejects_replacing_helper_mount() {
        let mut mounts = vec!["/tmp/replacement:/mantissa-sandbox-init:rw".to_string()];
        let error = bind_helper(&mut mounts, Path::new("/trusted/helper"))
            .expect_err("helper path must be reserved");

        assert!(error.to_string().contains("reserved"));
    }

    /// Duplicate environment entries must not override the policy recorded by Mantissa.
    #[test]
    fn sandbox_policy_replaces_all_environment_duplicates() {
        let mut env = vec![
            "MANTISSA_SANDBOX_POLICY=old".to_string(),
            "KEEP=value".to_string(),
            "MANTISSA_SANDBOX_POLICY=other".to_string(),
        ];

        set_policy(&mut env, "current".into());

        assert_eq!(env, vec!["KEEP=value", "MANTISSA_SANDBOX_POLICY=current"]);
    }
}
