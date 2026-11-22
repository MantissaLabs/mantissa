use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, ensure};
use tracing::warn;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::runtime::records::{ResolvedSecretFile, RuntimeSecretFiles};
use crate::runtime::registry_auth::RegistryAuth;
use crate::secrets::crypto::SecretKeyring;
use crate::secrets::types::SecretValue;
use crate::volumes::types::FilesystemOwnership;
use crate::workload::model::{
    WorkloadEnvironmentVariable, WorkloadSecretFile, WorkloadSecretReference,
};

use super::{WorkloadManager, WorkloadStartRequest};

/// Holds only the values needed to build the runtime request for one launch.
pub(super) struct ResolvedTaskSecrets {
    pub env: Zeroizing<Vec<String>>,
    pub files: Option<RuntimeSecretFiles>,
}

impl WorkloadManager {
    /// Checks local dependencies before scheduling so a missing version fails admission.
    pub(super) fn ensure_secret_dependencies(
        &self,
        requests: &[WorkloadStartRequest],
    ) -> Result<()> {
        for request in requests {
            let references = request
                .registry_auth
                .iter()
                .chain(request.env.iter().filter_map(|entry| entry.secret.as_ref()))
                .chain(request.secret_files.iter().map(|file| &file.secret));

            for reference in references {
                self.load_secret_reference(reference)?;
            }
        }

        Ok(())
    }

    /// Resolves the exact current version for image pull instructions sent to another node.
    pub(super) fn load_registry_auth_value(
        &self,
        reference: &WorkloadSecretReference,
    ) -> Result<SecretValue> {
        self.load_secret_reference(reference)
            .with_context(|| format!("registry_auth secret '{}'", reference.name))
    }

    /// Keeps the credentials needed to pull the image separate from guest environment data.
    pub(super) async fn resolve_registry_auth(
        &self,
        reference: Option<&WorkloadSecretReference>,
        image: &str,
    ) -> Result<Option<RegistryAuth>> {
        let Some(reference) = reference else {
            return Ok(None);
        };
        anyhow::ensure!(
            crate::images::reference::ManagedReference::parse(image)?.is_none(),
            "cluster images do not accept an external registry secret"
        );

        let value = self.load_registry_auth_value(reference)?;
        let keyring = self.secrets.secret_keyring.read().await;
        let plaintext = decrypt(&keyring, &value)?;

        RegistryAuth::from_config(&plaintext, image)
            .map(Some)
            .with_context(|| format!("registry_auth secret '{}'", reference.name))
    }

    /// Gets the login Docker needs for this pull. Mantissa issues a temporary
    /// login for a cluster image and reads the saved secret for an external image.
    pub(super) async fn resolve_docker_pull_auth(
        &self,
        source: &str,
        reference: Option<&WorkloadSecretReference>,
    ) -> Result<Option<RegistryAuth>> {
        if let Some(auth) = self
            .runtime
            .images
            .issue_managed_docker_pull_credentials(source)?
        {
            return Ok(Some(auth));
        }

        self.resolve_registry_auth(reference, source).await
    }

    /// Decrypts launch inputs without creating host files so each runtime can project them.
    pub(super) async fn resolve_runtime_secrets(
        &self,
        env: &[WorkloadEnvironmentVariable],
        files: &[WorkloadSecretFile],
    ) -> Result<ResolvedTaskSecrets> {
        let keyring = self.secrets.secret_keyring.read().await.clone();
        let mut cache = HashMap::new();
        let mut environment = Zeroizing::new(Vec::with_capacity(env.len() + files.len()));
        let mut entries = Vec::with_capacity(files.len());

        for entry in env {
            let name = environment_name(&entry.name)?;
            match (&entry.value, &entry.secret) {
                (Some(value), None) => environment.push(format!("{name}={value}")),
                (None, Some(reference)) => {
                    let bytes = self.decrypt_launch_secret(reference, &keyring, &mut cache)?;
                    let value = std::str::from_utf8(bytes).with_context(|| {
                        format!(
                            "secret '{}' cannot populate environment variable {name}",
                            reference.name
                        )
                    })?;
                    environment.push(format!("{name}={value}"));
                }
                _ => anyhow::bail!("environment variable {name} requires one value or secret"),
            }
        }

        for file in files {
            let target = file.path.trim();
            ensure!(
                Path::new(target).is_absolute(),
                "secret file target must be absolute"
            );

            if let Some(name) = &file.path_env_name {
                let name = environment_name(name)?;
                environment.push(format!("{name}={target}"));
            }

            let bytes = self.decrypt_launch_secret(&file.secret, &keyring, &mut cache)?;
            let mode = file.mode.unwrap_or(match file.ownership {
                FilesystemOwnership::FsGroup { .. } => 0o440,
                _ => 0o400,
            });
            let (uid, gid) = file
                .ownership
                .resolve_ids(unsafe { libc::geteuid() }, unsafe { libc::getegid() });

            entries.push(ResolvedSecretFile {
                bytes: Zeroizing::new(bytes.to_vec()),
                target: PathBuf::from(target),
                mode,
                uid,
                gid,
            });
        }

        let files = (!entries.is_empty()).then(|| RuntimeSecretFiles {
            node_id: self.local_node_id,
            entries: Arc::from(entries),
        });

        Ok(ResolvedTaskSecrets {
            env: environment,
            files,
        })
    }

    /// Removes Docker's staged bind sources once workload cleanup has released the container.
    pub(super) async fn cleanup_secret_artifacts(&self, task_id: Uuid) {
        let root = self.secrets.secret_runtime_root.join(task_id.to_string());

        match tokio::fs::remove_dir_all(&root).await {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => warn!(target: "task", %task_id, "remove staged secret files: {error}"),
        }
    }

    /// Loads and checks a reference before any backend receives its plaintext.
    pub(super) fn load_secret_reference(
        &self,
        reference: &WorkloadSecretReference,
    ) -> Result<SecretValue> {
        let name = reference.name.trim();
        ensure!(!name.is_empty(), "secret reference name cannot be empty");

        let value = self
            .secrets
            .secret_registry
            .get_by_name(name)?
            .ok_or_else(|| anyhow!("secret '{name}' not found"))?;
        require_version(reference, &value)?;

        Ok(value)
    }

    /// Shares one version snapshot per name across all projections for a launch.
    fn decrypt_launch_secret<'a>(
        &self,
        reference: &WorkloadSecretReference,
        keyring: &SecretKeyring,
        cache: &'a mut HashMap<String, (Uuid, Zeroizing<Vec<u8>>)>,
    ) -> Result<&'a [u8]> {
        use std::collections::hash_map::Entry;

        let name = reference.name.trim();
        let (version, bytes) = match cache.entry(name.to_owned()) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let value = self.load_secret_reference(reference)?;
                entry.insert((value.current_version.version_id, decrypt(keyring, &value)?))
            }
        };

        if let Some(requested) = reference.version_id {
            ensure!(
                requested == *version,
                "secret '{name}' version {requested} is unavailable"
            );
        }

        Ok(bytes)
    }
}

/// Rejects a rotated or otherwise unavailable pin even if a newer value is present.
fn require_version(reference: &WorkloadSecretReference, value: &SecretValue) -> Result<()> {
    if let Some(version) = reference.version_id {
        let name = reference.name.trim();
        ensure!(
            version == value.current_version.version_id,
            "secret '{name}' version {version} is unavailable"
        );
    }

    Ok(())
}

/// Decrypts a selected version and clears the temporary buffer when projection finishes.
fn decrypt(keyring: &SecretKeyring, value: &SecretValue) -> Result<Zeroizing<Vec<u8>>> {
    let version = &value.current_version;
    let bytes = keyring
        .decrypt(value.id, version.version_id, &version.ciphertext)
        .with_context(|| format!("decrypt secret '{}'", value.name))?;

    Ok(Zeroizing::new(bytes))
}

/// Rejects names that would change the meaning of a runtime environment assignment.
fn environment_name(name: &str) -> Result<&str> {
    let name = name.trim();
    ensure!(
        !name.is_empty() && !name.contains(['=', '\0']),
        "invalid workload environment variable name"
    );

    Ok(name)
}
