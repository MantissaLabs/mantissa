use std::path::{Path, PathBuf};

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
    use RuntimeSandboxAccessMode::{Read, ReadWrite};

    let working_directory = working_directory.map(PathBuf::from);
    let mut filesystem = Vec::new();

    for mount in volume_mounts {
        let access = if tools.allow_write && !mount.read_only {
            ReadWrite
        } else {
            Read
        };

        filesystem.push(RuntimeSandboxPathRule::directory(&mount.target, access));
    }

    for secret in secret_files {
        filesystem.push(RuntimeSandboxPathRule::file(&secret.path, Read));
    }

    // A working directory inside a mount inherits the mount's permissions.
    if let Some(path) = &working_directory
        && !filesystem.iter().any(|rule| path.starts_with(&rule.path))
    {
        let access = if tools.allow_write { ReadWrite } else { Read };
        filesystem.push(RuntimeSandboxPathRule::directory(path, access));
    }

    if tools.allow_write {
        add_optional_directory(&mut filesystem, "/tmp", ReadWrite);
        add_optional_directory(&mut filesystem, "/var/tmp", ReadWrite);
        add_optional_directory(&mut filesystem, "/usr/share/git-core/templates", Read);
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

/// Add an image default only when it preserves the grants required by the session.
fn add_optional_directory(
    filesystem: &mut Vec<RuntimeSandboxPathRule>,
    path: &str,
    access: RuntimeSandboxAccessMode,
) {
    let path = Path::new(path);

    if filesystem.iter().any(|rule| path.starts_with(&rule.path)) {
        return;
    }

    // Landlock combines grants. A writable parent would also grant writes
    // to a read-only mount or secret below it.
    if access == RuntimeSandboxAccessMode::ReadWrite
        && filesystem.iter().any(|rule| {
            rule.access == RuntimeSandboxAccessMode::Read && rule.path.starts_with(path)
        })
    {
        return;
    }

    filesystem.push(RuntimeSandboxPathRule::directory(path, access).optional());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::model::WorkloadSecretReference;
    use RuntimeSandboxAccessMode::{Read, ReadWrite};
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
        assert_eq!(
            policy.filesystem,
            [
                RuntimeSandboxPathRule::directory("/workspace", Read),
                RuntimeSandboxPathRule::directory("/cache", Read),
                RuntimeSandboxPathRule::file("/run/secrets/token", Read),
            ]
        );
    }

    /// A temporary directory named as a workspace stays required and a read-only
    /// mount at the other default path must not gain write access.
    #[test]
    fn agent_policy_preserves_explicit_temporary_directories() {
        let policy = agent_sandbox_policy(
            &AgentToolPolicy {
                allow_network: true,
                allow_write: true,
                ..Default::default()
            },
            Some("/var/tmp"),
            &[],
            &[WorkloadVolumeMount {
                volume_id: Uuid::new_v4(),
                volume_name: "cache".into(),
                target: "/tmp".into(),
                read_only: true,
            }],
        );

        assert_eq!(policy.network, RuntimeSandboxNetworkMode::AllowAll);
        assert_eq!(
            policy.filesystem,
            [
                RuntimeSandboxPathRule::directory("/tmp", Read),
                RuntimeSandboxPathRule::directory("/var/tmp", ReadWrite),
                RuntimeSandboxPathRule::directory("/usr/share/git-core/templates", Read).optional(),
            ]
        );
    }

    /// Neither a working directory nor a temporary directory may widen access
    /// to a read-only mount, even when one path contains the other.
    #[test]
    fn agent_policy_keeps_nested_mounts_read_only() {
        let policy = agent_sandbox_policy(
            &AgentToolPolicy {
                allow_write: true,
                ..Default::default()
            },
            Some("/tmp/data/project"),
            &[],
            &[
                WorkloadVolumeMount {
                    volume_id: Uuid::new_v4(),
                    volume_name: "data".into(),
                    target: "/tmp/data".into(),
                    read_only: true,
                },
                WorkloadVolumeMount {
                    volume_id: Uuid::new_v4(),
                    volume_name: "state".into(),
                    target: "/var".into(),
                    read_only: true,
                },
            ],
        );

        assert_eq!(
            policy.filesystem,
            [
                RuntimeSandboxPathRule::directory("/tmp/data", Read),
                RuntimeSandboxPathRule::directory("/var", Read),
                RuntimeSandboxPathRule::directory("/usr/share/git-core/templates", Read).optional(),
            ]
        );
    }
}
