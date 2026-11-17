use std::path::PathBuf;

use crate::runtime::types::{
    RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
    RuntimeSandboxPolicy,
};
use crate::workload::model::{WorkloadSecretFile, WorkloadVolumeMount};

use super::types::AgentToolPolicy;

/// Derives launch permissions from the session and the paths the run will mount.
pub(super) fn agent_sandbox_policy(
    tools: &AgentToolPolicy,
    working_directory: Option<&str>,
    secret_files: &[WorkloadSecretFile],
    volume_mounts: &[WorkloadVolumeMount],
) -> RuntimeSandboxPolicy {
    let working_directory = working_directory.map(PathBuf::from);
    let mut filesystem = Vec::new();

    for mount in volume_mounts {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::directory(
                mount.target.clone(),
                sandbox_access_for_mount(mount.read_only, tools.allow_write),
            ),
        );
    }

    for secret in secret_files {
        add_or_widen_sandbox_rule(
            &mut filesystem,
            RuntimeSandboxPathRule::file(secret.path.clone(), RuntimeSandboxAccessMode::Read),
        );
    }

    if tools.allow_write {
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
                if tools.allow_write {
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
        network: if tools.allow_network {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::model::WorkloadSecretReference;
    use uuid::Uuid;

    /// A writable volume does not grant write access when the session forbids it.
    #[test]
    fn agent_policy_restricts_writable_mounts_when_writes_are_blocked() {
        let policy = agent_sandbox_policy(
            &AgentToolPolicy::default(),
            Some("/workspace"),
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

    /// Permitted writes are limited to the work directory and runtime temp paths.
    #[test]
    fn agent_policy_grants_workspace_and_temp_writes() {
        let policy = agent_sandbox_policy(
            &AgentToolPolicy {
                allow_network: true,
                allow_write: true,
                ..Default::default()
            },
            Some("/workspace"),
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
