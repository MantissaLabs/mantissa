use std::path::PathBuf;

use crate::runtime::records::{RuntimeAttachment, RuntimeLaunchIdentity, RuntimeSecretFiles};
use crate::runtime::types::{RuntimeError, RuntimeResult};

/// Returns the node directory shared by Docker's bind setup and workload cleanup.
pub(crate) fn secret_staging_root(node_id: uuid::Uuid) -> PathBuf {
    PathBuf::from("/dev/shm")
        .join(format!("mantissa-secrets-{}", unsafe { libc::geteuid() }))
        .join(node_id.to_string())
}

/// Owns a distinct bind source for each create attempt so a retry cannot replace
/// a secret that an existing container still uses.
pub(super) struct StagedSecrets {
    directory: tempfile::TempDir,
    pub(super) attachments: Vec<RuntimeAttachment>,
}

impl StagedSecrets {
    /// Stages a request only after the manager has resolved the secret versions.
    pub(super) async fn prepare(
        secrets: Option<RuntimeSecretFiles>,
        launch: Option<RuntimeLaunchIdentity>,
    ) -> RuntimeResult<Option<Self>> {
        let Some(secrets) = secrets.filter(|secrets| !secrets.entries.is_empty()) else {
            return Ok(None);
        };
        let launch = launch.ok_or_else(|| {
            RuntimeError::OperationFailed(
                "Docker secret staging requires a workload identity".into(),
            )
        })?;

        tokio::task::spawn_blocking(move || stage(secrets, launch.workload_id))
            .await
            .map_err(|error| RuntimeError::OperationFailed(error.to_string()))?
            .map(Some)
            .map_err(|error| {
                RuntimeError::OperationFailed(format!("stage Docker secrets: {error:#}"))
            })
    }

    /// Retains the bind sources for later Docker starts, including after daemon restart.
    pub(super) fn retain(self) {
        let _path = self.directory.keep();
    }
}

/// Projects files into protected host tmpfs for Docker's read-only bind mounts.
#[cfg(target_os = "linux")]
fn stage(secrets: RuntimeSecretFiles, workload_id: uuid::Uuid) -> anyhow::Result<StagedSecrets> {
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    use rustix::fs::{Gid, Mode, Uid, fchmod, fchown};

    use crate::runtime::records::RuntimeAttachmentSource;

    let node = secret_staging_root(secrets.node_id);
    let base = node
        .parent()
        .ok_or_else(|| anyhow::anyhow!("missing secret staging parent"))?;
    let task = node.join(workload_id.to_string());

    for directory in [base, &node, &task] {
        secure_directory(directory)?;
    }

    let directory = tempfile::Builder::new()
        .prefix("create-")
        .tempdir_in(task)?;
    let mut attachments = Vec::with_capacity(secrets.entries.len());

    for (index, secret) in secrets.entries.iter().enumerate() {
        let path = directory.path().join(format!("secret-{index}"));
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&secret.bytes)?;
        fchown(
            &file,
            Some(Uid::from_raw(secret.uid)),
            Some(Gid::from_raw(secret.gid)),
        )?;
        fchmod(&file, Mode::from_raw_mode(secret.mode))?;

        attachments.push(RuntimeAttachment {
            id: uuid::Uuid::new_v4(),
            source: RuntimeAttachmentSource::HostPath(path),
            target: secret.target.clone(),
            read_only: true,
        });
    }

    Ok(StagedSecrets {
        directory,
        attachments,
    })
}

/// Verifies ownership, mode, and filesystem before placing plaintext under a shared tmpfs.
#[cfg(target_os = "linux")]
fn secure_directory(path: &std::path::Path) -> anyhow::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    use anyhow::ensure;
    use rustix::fs::{Mode, OFlags, fstat, fstatfs, open};

    let mut builder = std::fs::DirBuilder::new();
    builder.mode(0o700);
    match builder.create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }

    let directory = open(
        path,
        OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let metadata = fstat(&directory)?;
    ensure!(
        metadata.st_uid == unsafe { libc::geteuid() } && metadata.st_mode & 0o777 == 0o700,
        "secret staging directory must be private to the runtime user"
    );
    ensure!(
        fstatfs(&directory)?.f_type as u64 == libc::TMPFS_MAGIC as u64,
        "Docker file secrets require tmpfs"
    );

    Ok(())
}

/// Rejects Docker file projection on hosts without the Linux staging filesystem.
#[cfg(not(target_os = "linux"))]
fn stage(_secrets: RuntimeSecretFiles, _workload_id: uuid::Uuid) -> anyhow::Result<StagedSecrets> {
    anyhow::bail!("Docker file secrets require Linux tmpfs")
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::os::unix::fs::MetadataExt;
    use std::sync::Arc;

    use crate::runtime::records::{ResolvedSecretFile, RuntimeAttachmentSource};

    use super::*;

    /// Confirms Docker creates an isolated bind source without altering an earlier attempt.
    #[test]
    fn docker_secret_staging_keeps_distinct_private_sources() -> anyhow::Result<()> {
        let node_id = uuid::Uuid::new_v4();
        let workload_id = uuid::Uuid::new_v4();
        let files = RuntimeSecretFiles {
            node_id,
            entries: Arc::from([ResolvedSecretFile {
                bytes: b"test-file".to_vec().into(),
                target: "/run/credentials/token".into(),
                mode: 0o400,
                uid: unsafe { libc::geteuid() },
                gid: unsafe { libc::getegid() },
            }]),
        };

        let first = stage(files.clone(), workload_id)?;
        let second = stage(files, workload_id)?;
        let first_file = &first.attachments[0];
        let second_file = &second.attachments[0];
        let RuntimeAttachmentSource::HostPath(first_path) = &first_file.source else {
            anyhow::bail!("first Docker secret did not produce a bind source");
        };
        let RuntimeAttachmentSource::HostPath(second_path) = &second_file.source else {
            anyhow::bail!("second Docker secret did not produce a bind source");
        };

        assert!(first_file.read_only && second_file.read_only);
        assert_ne!(first_path, second_path);
        assert_eq!(std::fs::read(first_path)?, b"test-file");
        assert_eq!(std::fs::metadata(first_path)?.mode() & 0o777, 0o400);

        drop(first);
        drop(second);
        std::fs::remove_dir_all(secret_staging_root(node_id))?;

        Ok(())
    }
}
