use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use mantissa_guest::artifact::{BootConfiguration, BootIndex, BootManifest};
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::images::config::SignaturePolicy;
use crate::runtime::resources::RuntimeStorageReservation;
use crate::workload::execution::ImagePlatformManifest;

use super::cache::DiskCache;
use super::registry::{Descriptor, RegistrySession};
use super::{ImageError, ImageResult};

const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// Verified boot files retained by every instance using this index and architecture.
/// Eviction releases the storage charge only after instances stop using these files
/// and the files are removed.
pub struct PreparedBoot {
    pub index_digest: String,
    pub manifest_digest: String,
    pub directory: PathBuf,
    pub configuration: BootConfiguration,
    _storage: Arc<RuntimeStorageReservation>,
}

struct BootMetadata {
    index_digest: String,
    manifest_digest: String,
    configuration: BootConfiguration,
    index_bytes: Vec<u8>,
    manifest_bytes: Vec<u8>,
    configuration_bytes: Vec<u8>,
    signature: Vec<u8>,
}

/// Boot and application files share one physical storage budget, while their formats
/// and lifetimes remain independent.
pub(super) struct BootCache {
    root: PathBuf,
    disks: Arc<DiskCache>,
    policy: SignaturePolicy,
    entries: Mutex<BTreeMap<String, Arc<PreparedBoot>>>,
    preparation: tokio::sync::Mutex<()>,
    waiters: Semaphore,
    cleanup: Mutex<Vec<PendingCleanup>>,
}

struct PendingCleanup {
    path: PathBuf,
    _storage: Arc<RuntimeStorageReservation>,
}

struct BootStaging {
    cache: Weak<BootCache>,
    pending: Option<PendingCleanup>,
}

impl Drop for BootStaging {
    /// Cancellation retains both files and their byte charge until cleanup actually succeeds.
    fn drop(&mut self) {
        if let (Some(cache), Some(pending)) = (self.cache.upgrade(), self.pending.take()) {
            cache.cleanup.lock().push(pending);
        }
    }
}

impl BootCache {
    /// Revalidates saved signed bundles and restores their charges before new downloads.
    pub(super) async fn open(
        root: PathBuf,
        disks: Arc<DiskCache>,
        policy: SignaturePolicy,
        max_waiters: usize,
    ) -> ImageResult<Arc<Self>> {
        for directory in [root.clone(), root.join("entries"), root.join("staging")] {
            tokio::fs::create_dir_all(directory)
                .await
                .map_err(boot_io)?;
        }

        let cache = Arc::new(Self {
            root,
            disks,
            policy,
            entries: Mutex::new(BTreeMap::new()),
            preparation: tokio::sync::Mutex::new(()),
            waiters: Semaphore::new(max_waiters),
            cleanup: Mutex::new(Vec::new()),
        });
        let mut staging = tokio::fs::read_dir(cache.root.join("staging"))
            .await
            .map_err(boot_io)?;

        while let Some(entry) = staging.next_entry().await.map_err(boot_io)? {
            tokio::fs::remove_dir_all(entry.path())
                .await
                .map_err(boot_io)?;
        }

        let mut entries = tokio::fs::read_dir(cache.root.join("entries"))
            .await
            .map_err(boot_io)?;

        while let Some(entry) = entries.next_entry().await.map_err(boot_io)? {
            let directory = entry.path();
            let index_bytes = super::read_file(&directory.join("index.json"), MAX_METADATA_BYTES)
                .await
                .map_err(boot_io)?;
            let signature = super::read_file(&directory.join("signature.json"), MAX_METADATA_BYTES)
                .await
                .map_err(boot_io)?;
            super::signatures::verify_boot_bundle(&index_bytes, &signature, &cache.policy, None)
                .await?;

            let index: BootIndex = serde_json::from_slice(&index_bytes).map_err(boot_format)?;
            let selected = index.select(std::env::consts::ARCH).map_err(boot_format)?;
            let index_digest = digest(&index_bytes);
            let metadata = local_metadata(&directory, &index_digest, &selected.digest).await?;
            let expected_key = cache_key(&index_digest, std::env::consts::ARCH)?;

            if entry.file_name().to_str() != Some(expected_key.as_str()) {
                return Err(ImageError::Verification(
                    "boot cache directory differs from its signed index".into(),
                ));
            }

            verify_files(&directory, &metadata.configuration).await?;
            let bytes = metadata_bytes(&metadata)?;
            let storage = Arc::new(cache.disks.restore_storage(bytes)?);
            let prepared = Arc::new(PreparedBoot {
                index_digest,
                manifest_digest: selected.digest.clone(),
                directory,
                configuration: metadata.configuration,
                _storage: storage,
            });
            cache.entries.lock().insert(expected_key, prepared);
        }

        Ok(cache)
    }

    /// Serializes cold boot downloads while warm lookups avoid registry requests.
    pub(super) async fn prepare(
        self: &Arc<Self>,
        session: RegistrySession,
        expected_manifest: &str,
    ) -> ImageResult<Arc<PreparedBoot>> {
        let index_digest = session.reference.digest().ok_or_else(|| {
            ImageError::Unsupported("boot bundle must use an immutable digest".into())
        })?;
        let key = cache_key(index_digest, std::env::consts::ARCH)?;

        if let Some(prepared) = self.entries.lock().get(&key).cloned() {
            return check_selected(prepared, expected_manifest);
        }

        let _waiter = self
            .waiters
            .try_acquire()
            .map_err(|_| ImageError::Capacity("boot preparation queue is full".into()))?;
        let _preparation = self.preparation.lock().await;

        if let Some(prepared) = self.entries.lock().get(&key).cloned() {
            return check_selected(prepared, expected_manifest);
        }

        self.cleanup_pending().await?;
        let metadata = fetch_metadata(&session, &self.policy, std::env::consts::ARCH).await?;

        if metadata.manifest_digest != expected_manifest {
            return Err(ImageError::Verification(
                "boot manifest differs from the saved workload assignment".into(),
            ));
        }

        let storage = self.reserve(metadata_bytes(&metadata)?).await?;
        let path = self
            .root
            .join("staging")
            .join(uuid::Uuid::new_v4().to_string());
        let mut staging = BootStaging {
            cache: Arc::downgrade(self),
            pending: Some(PendingCleanup {
                path: path.clone(),
                _storage: storage.clone(),
            }),
        };
        tokio::fs::create_dir(&path).await.map_err(boot_io)?;

        for (name, descriptor) in payloads(&metadata.configuration) {
            session
                .download(&registry_descriptor(descriptor), &path.join(name))
                .await?;
        }

        for (name, bytes) in [
            ("index.json", metadata.index_bytes.as_slice()),
            ("manifest.json", metadata.manifest_bytes.as_slice()),
            ("boot.json", metadata.configuration_bytes.as_slice()),
            ("signature.json", metadata.signature.as_slice()),
        ] {
            let mut file = tokio::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(path.join(name))
                .await
                .map_err(boot_io)?;
            use tokio::io::AsyncWriteExt;
            file.write_all(bytes).await.map_err(boot_io)?;
            file.flush().await.map_err(boot_io)?;
            file.sync_all().await.map_err(boot_io)?;
        }

        verify_files(&path, &metadata.configuration).await?;
        let directory = self.root.join("entries").join(&key);

        // Rename and transfer ownership without an await between them. Cancellation cannot
        // leave published files without either a cache reference or cleanup ownership.
        std::fs::rename(&path, &directory).map_err(boot_io)?;

        if let Some(pending) = &mut staging.pending {
            pending.path = directory.clone();
        }

        std::fs::File::open(self.root.join("entries"))
            .and_then(|directory| directory.sync_all())
            .map_err(boot_io)?;
        let prepared = Arc::new(PreparedBoot {
            index_digest: metadata.index_digest,
            manifest_digest: metadata.manifest_digest,
            directory,
            configuration: metadata.configuration,
            _storage: storage,
        });
        self.entries.lock().insert(key, prepared.clone());
        staging.pending.take();

        Ok(prepared)
    }

    /// Reuses an accepted execution's boot files during registry downtime.
    pub(super) fn cached(
        &self,
        index: &str,
        manifest: &str,
    ) -> ImageResult<Option<Arc<PreparedBoot>>> {
        let key = cache_key(index, std::env::consts::ARCH)?;
        self.entries
            .lock()
            .get(&key)
            .cloned()
            .map(|prepared| check_selected(prepared, manifest))
            .transpose()
    }

    /// Evicts only unreferenced boot files, retaining their charge if deletion fails.
    async fn reserve(self: &Arc<Self>, bytes: u64) -> ImageResult<Arc<RuntimeStorageReservation>> {
        loop {
            match self.disks.reserve(bytes).await {
                Ok(storage) => return Ok(Arc::new(storage)),
                Err(ImageError::Capacity(_)) => {}
                Err(error) => return Err(error),
            }

            let retired = {
                let mut entries = self.entries.lock();
                let key = entries
                    .iter()
                    .find(|(_, entry)| Arc::strong_count(entry) == 1)
                    .map(|(key, _)| key.clone())
                    .ok_or_else(|| {
                        ImageError::Capacity("all boot cache entries are in use".into())
                    })?;
                entries.remove(&key).ok_or_else(|| {
                    ImageError::Preparation("boot cache entry disappeared during eviction".into())
                })?
            };

            let cache = self.clone();
            tokio::task::spawn_blocking(move || {
                if let Err(error) = std::fs::remove_dir_all(&retired.directory) {
                    cache.cleanup.lock().push(PendingCleanup {
                        path: retired.directory.clone(),
                        _storage: retired._storage.clone(),
                    });
                    return Err(boot_io(error));
                }

                Ok(())
            })
            .await
            .map_err(|_| ImageError::Preparation("boot eviction task stopped".into()))??;
        }
    }

    /// Completes abandoned preparation before allowing its physical space to be reused.
    async fn cleanup_pending(self: &Arc<Self>) -> ImageResult<()> {
        let cache = self.clone();

        tokio::task::spawn_blocking(move || {
            let mut failure = None;
            cache
                .cleanup
                .lock()
                .retain(|entry| match std::fs::remove_dir_all(&entry.path) {
                    Ok(()) => false,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                    Err(error) => {
                        failure = Some(error);
                        true
                    }
                });

            failure.map_or(Ok(()), |error| Err(boot_io(error)))
        })
        .await
        .map_err(|_| ImageError::Preparation("boot cleanup task stopped".into()))?
    }
}

/// Authorizes the boot index at submission and retains only supported application platforms.
pub(super) async fn resolve_platforms(
    session: &RegistrySession,
    policy: &SignaturePolicy,
    platforms: &mut Vec<ImagePlatformManifest>,
) -> ImageResult<()> {
    let (_, digest, bytes) = session.manifest(&session.reference, None).await?;
    super::signatures::verify_boot(session, &digest, &bytes, policy).await?;
    let index: BootIndex = serde_json::from_slice(&bytes).map_err(boot_format)?;
    let mut supported = Vec::new();

    for platform in platforms.drain(..) {
        let Ok(selected) = index.select(&platform.architecture) else {
            continue;
        };
        let metadata = fetch_platform(session, selected).await?;
        metadata
            .0
            .validate(&platform.architecture, &firecracker_version()?)
            .map_err(boot_format)?;
        supported.push(ImagePlatformManifest {
            boot_manifest_digest: Some(selected.digest.clone()),
            ..platform
        });
    }

    if supported.is_empty() {
        return Err(ImageError::Unsupported(
            "approved boot bundle has no matching application architecture".into(),
        ));
    }

    *platforms = supported;

    Ok(())
}

/// Fetches the selected metadata only after the signed index has been authenticated.
async fn fetch_metadata(
    session: &RegistrySession,
    policy: &SignaturePolicy,
    architecture: &str,
) -> ImageResult<BootMetadata> {
    let (_, index_digest, index_bytes) = session.manifest(&session.reference, None).await?;
    let signature =
        super::signatures::verify_boot(session, &index_digest, &index_bytes, policy).await?;
    let index: BootIndex = serde_json::from_slice(&index_bytes).map_err(boot_format)?;
    let selected = index.select(architecture).map_err(boot_format)?;
    let (configuration, manifest_bytes, configuration_bytes) =
        fetch_platform(session, selected).await?;
    configuration
        .validate(architecture, &firecracker_version()?)
        .map_err(boot_format)?;

    Ok(BootMetadata {
        index_digest,
        manifest_digest: selected.digest.clone(),
        configuration,
        index_bytes,
        manifest_bytes,
        configuration_bytes,
        signature,
    })
}

/// Checks the architecture manifest and its exact configuration bytes against the index.
async fn fetch_platform(
    session: &RegistrySession,
    selected: &mantissa_guest::artifact::PlatformManifest,
) -> ImageResult<(BootConfiguration, Vec<u8>, Vec<u8>)> {
    let descriptor = registry_descriptor(&selected.descriptor());
    let reference = session.reference.clone_with_digest(selected.digest.clone());
    let (_, _, manifest_bytes) = session.manifest(&reference, Some(&descriptor)).await?;
    let manifest: BootManifest = serde_json::from_slice(&manifest_bytes).map_err(boot_format)?;
    let bytes = session
        .blob(&registry_descriptor(&manifest.config), MAX_METADATA_BYTES)
        .await?;
    let configuration: BootConfiguration = serde_json::from_slice(&bytes).map_err(boot_format)?;
    manifest.validate(&configuration).map_err(boot_format)?;

    Ok((configuration, manifest_bytes, bytes))
}

/// Revalidates cache metadata from its signed index rather than trusting a completion filename.
async fn local_metadata(
    directory: &Path,
    index_digest: &str,
    manifest_digest: &str,
) -> ImageResult<BootMetadata> {
    let index_bytes = super::read_file(&directory.join("index.json"), MAX_METADATA_BYTES)
        .await
        .map_err(boot_io)?;
    let index: BootIndex = serde_json::from_slice(&index_bytes).map_err(boot_format)?;
    let selected = index.select(std::env::consts::ARCH).map_err(boot_format)?;
    let manifest_bytes = super::read_file(&directory.join("manifest.json"), MAX_METADATA_BYTES)
        .await
        .map_err(boot_io)?;
    super::registry::verify_bytes(&manifest_bytes, manifest_digest, Some(selected.size))?;
    let manifest: BootManifest = serde_json::from_slice(&manifest_bytes).map_err(boot_format)?;
    let configuration_bytes = super::read_file(&directory.join("boot.json"), MAX_METADATA_BYTES)
        .await
        .map_err(boot_io)?;
    super::registry::verify_bytes(
        &configuration_bytes,
        &manifest.config.digest,
        Some(manifest.config.size),
    )?;
    let configuration: BootConfiguration =
        serde_json::from_slice(&configuration_bytes).map_err(boot_format)?;
    manifest.validate(&configuration).map_err(boot_format)?;
    let signature = super::read_file(&directory.join("signature.json"), MAX_METADATA_BYTES)
        .await
        .map_err(boot_io)?;

    Ok(BootMetadata {
        index_digest: index_digest.into(),
        manifest_digest: manifest_digest.into(),
        configuration,
        index_bytes,
        manifest_bytes,
        configuration_bytes,
        signature,
    })
}

/// Verifies the boot payloads before making them readable by the jail's non-root user.
/// The cache root stays private and the jail mounts the files read-only.
async fn verify_files(directory: &Path, configuration: &BootConfiguration) -> ImageResult<()> {
    let directory = directory.to_path_buf();
    let configuration = configuration.clone();
    let version = firecracker_version()?;

    tokio::task::spawn_blocking(move || {
        configuration
            .verify(&directory, std::env::consts::ARCH, &version)
            .map_err(boot_format)?;

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            for name in ["kernel", "initramfs.cpio"] {
                let mode = std::fs::Permissions::from_mode(0o444);
                std::fs::set_permissions(directory.join(name), mode).map_err(boot_io)?;
            }
        }

        Ok(())
    })
    .await
    .map_err(|_| ImageError::Verification("boot verification task stopped".into()))?
}

/// Accounts for delivered files and their bounded verification metadata before download.
fn metadata_bytes(metadata: &BootMetadata) -> ImageResult<u64> {
    payloads(&metadata.configuration).iter().try_fold(
        (metadata.index_bytes.len()
            + metadata.manifest_bytes.len()
            + metadata.configuration_bytes.len()
            + metadata.signature.len()) as u64,
        |total, (_, descriptor)| {
            total
                .checked_add(descriptor.size)
                .ok_or_else(|| ImageError::Limit("boot storage accounting overflow".into()))
        },
    )
}

/// Keeps payload filenames shared by downloads, verification, and jail preparation.
fn payloads(
    configuration: &BootConfiguration,
) -> [(&str, &mantissa_guest::artifact::Descriptor); 3] {
    [
        ("kernel", &configuration.kernel),
        ("kernel.config", &configuration.kernel_configuration),
        ("initramfs.cpio", &configuration.initramfs),
    ]
}

/// Prevents a cached architecture from replacing the manifest selected during placement.
fn check_selected(prepared: Arc<PreparedBoot>, expected: &str) -> ImageResult<Arc<PreparedBoot>> {
    if prepared.manifest_digest != expected {
        return Err(ImageError::Verification(
            "cached boot manifest differs from the saved assignment".into(),
        ));
    }

    Ok(prepared)
}

/// Restricts cache paths to validated content identities and supported host architectures.
fn cache_key(index: &str, architecture: &str) -> ImageResult<String> {
    crate::workload::execution::validate_digest(index).map_err(boot_format)?;

    if !["aarch64", "x86_64"].contains(&architecture) {
        return Err(ImageError::Unsupported("boot cache architecture".into()));
    }

    Ok(format!(
        "{}-{architecture}",
        index.trim_start_matches("sha256:")
    ))
}

/// Preserves the authenticated descriptor while using the shared bounded registry transport.
fn registry_descriptor(descriptor: &mantissa_guest::artifact::Descriptor) -> Descriptor {
    Descriptor {
        media_type: descriptor.media_type.clone(),
        digest: descriptor.digest.clone(),
        size: descriptor.size,
        ..Default::default()
    }
}

/// Uses the single pinned release definition for compatibility with the installed VMM.
fn firecracker_version() -> ImageResult<String> {
    Ok(mantissa_guest::artifact::release()
        .map_err(boot_format)?
        .firecracker)
}

/// Computes the identity of exactly the bytes covered by a boot signature.
fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    format!("sha256:{:x}", Sha256::digest(bytes))
}

/// Retains an operation context without quoting registry credentials or guest configuration.
fn boot_io(error: std::io::Error) -> ImageError {
    ImageError::storage(error, "boot cache filesystem operation")
}

/// Keeps malformed trusted-artifact metadata separate from retryable transport failures.
fn boot_format(error: impl std::fmt::Display) -> ImageError {
    ImageError::Verification(format!("invalid boot artifact: {error}"))
}
