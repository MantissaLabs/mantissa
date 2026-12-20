use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Weak};

use mantissa_guest::artifact::{BootConfiguration, BootIndex, BootManifest};
use parking_lot::Mutex;
use tokio::sync::Semaphore;

use crate::runtime::resources::RuntimeStorageReservation;
use crate::store::replicated::registry_catalog::GuestRelease;
use crate::workload::execution::ImagePlatformManifest;

use super::cache::DiskCache;
use super::registry::{Descriptor, RegistrySession};
use super::signatures::BootTrust;
use super::{ImageError, ImageResult};

const MAX_METADATA_BYTES: u64 = 1024 * 1024;

/// Approved repository reference paired with the verified files for this launch.
#[derive(Clone)]
pub struct PreparedBoot {
    pub(crate) reference: String,
    pub(crate) files: Arc<BootFiles>,
}

/// Verified boot files shared across repositories serving the same signed index.
/// Eviction releases the storage charge only after instances stop using these files
/// and the files are removed.
pub(crate) struct BootFiles {
    pub(crate) manifest_digest: String,
    pub(crate) directory: PathBuf,
    pub(crate) configuration: BootConfiguration,
    storage: Arc<RuntimeStorageReservation>,
    trust: Mutex<[u8; 32]>,
}

impl BootFiles {
    /// Checks the existing proof again when the operator's trust files change.
    pub(super) async fn verify_trust(&self, index: &str, trust: &BootTrust) -> ImageResult<()> {
        if *self.trust.lock() != trust.fingerprint {
            self.verify_cached_boot_signature(index, trust).await?;
            *self.trust.lock() = trust.fingerprint;
        }

        Ok(())
    }

    /// Verifies the saved index bytes and signature against the current trust
    /// policy before Firecracker boots the cached files.
    pub(super) async fn verify_cached_boot_signature(
        &self,
        index: &str,
        trust: &BootTrust,
    ) -> ImageResult<()> {
        let (bytes, signature) = read_signature(&self.directory).await?;
        super::registry::verify_bytes(&bytes, index, None)?;

        trust.verify(&bytes, &signature, None).await
    }
}

struct BootMetadata {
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
    owners: Arc<BootOwners>,
    entries: Mutex<BTreeMap<String, Arc<BootFiles>>>,
    rejected: Mutex<BTreeMap<OsString, PendingCleanup>>,
    preparation: tokio::sync::Mutex<()>,
    waiters: Semaphore,
    cleanup: Mutex<Vec<PendingCleanup>>,
}

/// Pins recovered boot files until their jail mounts have been removed.
#[cfg(target_os = "linux")]
pub(crate) struct BootCachePin {
    _guard: Arc<()>,
}

#[derive(Default)]
pub(super) struct BootOwners {
    entries: Mutex<BTreeMap<String, Weak<()>>>,
}

impl BootOwners {
    /// Reserves the saved cache path even when its files fail current signature checks.
    #[cfg(target_os = "linux")]
    pub(super) fn hold(&self, index: &str) -> ImageResult<BootCachePin> {
        let key = cache_key(index, std::env::consts::ARCH)?;
        let mut entries = self.entries.lock();
        let entry = entries.entry(key).or_default();
        let guard = entry.upgrade().unwrap_or_else(|| {
            let guard = Arc::new(());
            *entry = Arc::downgrade(&guard);

            guard
        });

        Ok(BootCachePin { _guard: guard })
    }

    /// Checks the owner before removing a rejected or otherwise unreferenced directory.
    fn in_use(&self, key: Option<&str>) -> bool {
        let entries = self.entries.lock();
        match key {
            Some(key) => entries
                .get(key)
                .is_some_and(|owner| owner.strong_count() > 0),
            None => entries.values().any(|owner| owner.strong_count() > 0),
        }
    }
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
        owners: Arc<BootOwners>,
        images: &super::ImageService,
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
            owners,
            entries: Mutex::new(BTreeMap::new()),
            rejected: Mutex::new(BTreeMap::new()),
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
            let key = entry.file_name();
            match restore_entry(&directory, &key, images).await {
                Ok((key, metadata, trust)) => {
                    let storage =
                        Arc::new(cache.disks.restore_storage(metadata_bytes(&metadata)?)?);
                    let prepared = Arc::new(BootFiles {
                        manifest_digest: metadata.manifest_digest,
                        directory,
                        configuration: metadata.configuration,
                        storage,
                        trust: Mutex::new(trust),
                    });
                    cache.entries.lock().insert(key, prepared);
                }
                Err(error) => {
                    tracing::warn!(path = %directory.display(), %error, "excluding a rejected boot bundle from the cache");
                    let bytes = rejected_bytes(directory.clone()).await?;
                    let storage = Arc::new(cache.disks.restore_storage(bytes)?);
                    cache.rejected.lock().insert(
                        key,
                        PendingCleanup {
                            path: directory,
                            _storage: storage,
                        },
                    );
                }
            }
        }

        Ok(cache)
    }

    /// Serializes cold boot downloads while warm lookups avoid registry requests.
    pub(super) async fn prepare(
        self: &Arc<Self>,
        session: RegistrySession,
        expected_manifest: &str,
        trust: &BootTrust,
    ) -> ImageResult<Arc<BootFiles>> {
        let index_digest = session.reference.digest().ok_or_else(|| {
            ImageError::Unsupported("boot bundle must use an immutable digest".into())
        })?;
        let key = cache_key(index_digest, std::env::consts::ARCH)?;

        let _waiter = self
            .waiters
            .try_acquire()
            .map_err(|_| ImageError::Capacity("boot preparation queue is full".into()))?;
        let _preparation = self.preparation.lock().await;

        if let Some(prepared) = self.cached(index_digest, expected_manifest, trust).await? {
            return Ok(prepared);
        }

        self.cleanup_pending().await?;
        self.cleanup_rejected().await?;
        if self.rejected.lock().contains_key(OsStr::new(&key)) {
            return Err(ImageError::Verification(
                "rejected boot cache entry is awaiting cleanup".into(),
            ));
        }

        let metadata = fetch_metadata(&session, trust, std::env::consts::ARCH).await?;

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
        let prepared = Arc::new(BootFiles {
            manifest_digest: metadata.manifest_digest,
            directory,
            configuration: metadata.configuration,
            storage,
            trust: Mutex::new(trust.fingerprint),
        });
        self.entries.lock().insert(key, prepared.clone());
        staging.pending.take();

        Ok(prepared)
    }

    /// Reuses verified files offline while requiring fresh signature approval after trust changes.
    pub(super) async fn cached(
        &self,
        index: &str,
        manifest: &str,
        trust: &BootTrust,
    ) -> ImageResult<Option<Arc<BootFiles>>> {
        let key = cache_key(index, std::env::consts::ARCH)?;
        let prepared = self.entries.lock().get(&key).cloned();
        if let Some(prepared) = prepared {
            let prepared = check_selected(prepared, manifest)?;
            prepared.verify_trust(index, trust).await?;

            return Ok(Some(prepared));
        }

        Ok(None)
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
                    .find(|(key, entry)| {
                        Arc::strong_count(entry) == 1 && !self.owners.in_use(Some(key))
                    })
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
                        _storage: retired.storage.clone(),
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

    /// Releases rejected entries only after runtime recovery has recorded their jail owners.
    pub(super) async fn cleanup_rejected(self: &Arc<Self>) -> ImageResult<()> {
        if self.rejected.lock().is_empty() {
            return Ok(());
        }

        let cache = self.clone();
        tokio::task::spawn_blocking(move || {
            cache.rejected.lock().retain(|key, pending| {
                if cache.owners.in_use(key.to_str()) {
                    return true;
                }

                match remove_rejected(&pending.path) {
                    Ok(()) => false,
                    Err(error) => {
                        tracing::warn!(path = %pending.path.display(), %error, "could not remove a rejected boot bundle");
                        true
                    }
                }
            });
        })
        .await
        .map_err(|_| ImageError::Preparation("rejected boot cleanup task stopped".into()))
    }
}

/// Authorizes the boot index at submission and retains only supported application platforms.
pub(super) async fn resolve_platforms(
    session: &RegistrySession,
    trust: &BootTrust,
    platforms: &mut Vec<ImagePlatformManifest>,
    require_gpu_sandbox: bool,
) -> ImageResult<()> {
    let (_, digest, bytes) = session.manifest(&session.reference, None).await?;
    super::signatures::verify_boot(session, &digest, &bytes, trust).await?;
    let index: BootIndex = serde_json::from_slice(&bytes).map_err(boot_format)?;
    let mut supported = Vec::new();

    for platform in platforms.drain(..) {
        let Ok(selected) = index.select(&platform.architecture) else {
            continue;
        };
        let (configuration, _, _) = fetch_platform(session, selected).await?;
        configuration
            .validate(&platform.architecture, &firecracker_version()?)
            .map_err(boot_format)?;

        if require_gpu_sandbox {
            configuration
                .require_gpu_sandbox()
                .map_err(|error| ImageError::Unsupported(error.to_string()))?;
        }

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

/// Checks the guest signature and downloads the AMD64 and ARM64 boot files.
/// The cluster can select the release only after both builds pass verification.
pub(super) async fn verify_guest_release(
    session: &RegistrySession,
    trust: &BootTrust,
    verification_key: Option<String>,
) -> ImageResult<GuestRelease> {
    let (_, digest, bytes) = session.manifest(&session.reference, None).await?;
    let signature = super::signatures::verify_boot(session, &digest, &bytes, trust).await?;
    let signer = trust
        .verify_and_identify_signer(&bytes, &signature, None)
        .await?;
    let index: BootIndex = serde_json::from_slice(&bytes).map_err(boot_format)?;
    let version = firecracker_version()?;
    let mut identity = None;

    for architecture in ["x86_64", "aarch64"] {
        let selected = index.select(architecture).map_err(boot_format)?;
        let (configuration, _, _) = fetch_platform(session, selected).await?;
        configuration
            .validate(architecture, &version)
            .map_err(boot_format)?;

        let staging = tempfile::tempdir().map_err(boot_io)?;
        for (name, descriptor) in payloads(&configuration) {
            session
                .download(&registry_descriptor(descriptor), &staging.path().join(name))
                .await?;
        }
        let candidate =
            verify_downloaded_guest_files(staging, configuration, architecture, version.clone())
                .await?;
        if identity.as_ref().is_some_and(|known| known != &candidate) {
            return Err(ImageError::Verification(
                "guest architectures have different release or driver versions".into(),
            ));
        }
        identity = Some(candidate);
    }

    let (version, kernel_version, nvidia_driver) = identity
        .ok_or_else(|| ImageError::Verification("guest release has no platforms".into()))?;
    Ok(GuestRelease {
        digest: digest.parse().map_err(boot_format)?,
        nvidia_digest: index
            .annotations
            .map(|value| value.nvidia_digest.parse())
            .transpose()
            .map_err(boot_format)?,
        nvidia_driver,
        version,
        kernel_version,
        signer,
        verification_key,
    })
}

/// Checks the downloaded kernel, configuration, and startup filesystem.
/// An admin can approve both builds without booting a VM.
async fn verify_downloaded_guest_files(
    staging: tempfile::TempDir,
    configuration: BootConfiguration,
    architecture: &'static str,
    firecracker: String,
) -> ImageResult<(String, String, Option<String>)> {
    tokio::task::spawn_blocking(move || {
        configuration
            .verify(staging.path(), architecture, &firecracker)
            .map_err(boot_format)?;
        Ok((
            configuration.release,
            configuration.kernel_version,
            configuration.nvidia_driver,
        ))
    })
    .await
    .map_err(|_| ImageError::Verification("guest verification task stopped".into()))?
}

/// Fetches the selected metadata only after the signed index has been authenticated.
async fn fetch_metadata(
    session: &RegistrySession,
    trust: &BootTrust,
    architecture: &str,
) -> ImageResult<BootMetadata> {
    let (_, index_digest, index_bytes) = session.manifest(&session.reference, None).await?;
    let signature =
        super::signatures::verify_boot(session, &index_digest, &index_bytes, trust).await?;
    let index: BootIndex = serde_json::from_slice(&index_bytes).map_err(boot_format)?;
    let selected = index.select(architecture).map_err(boot_format)?;
    let (configuration, manifest_bytes, configuration_bytes) =
        fetch_platform(session, selected).await?;
    configuration
        .validate(architecture, &firecracker_version()?)
        .map_err(boot_format)?;

    Ok(BootMetadata {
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
async fn restore_entry(
    directory: &Path,
    name: &OsStr,
    images: &super::ImageService,
) -> ImageResult<(String, BootMetadata, [u8; 32])> {
    if !tokio::fs::symlink_metadata(directory)
        .await
        .map_err(boot_io)?
        .is_dir()
    {
        return Err(ImageError::Verification(
            "boot cache entry is not a directory".into(),
        ));
    }

    let (index_bytes, signature) = read_signature(directory).await?;
    let index_digest = digest(&index_bytes);
    let trust = images.restore_boot_trust(&index_digest).await?;
    trust.verify(&index_bytes, &signature, None).await?;
    let key = cache_key(&index_digest, std::env::consts::ARCH)?;
    if name != OsStr::new(&key) {
        return Err(ImageError::Verification(
            "boot cache directory differs from its signed index".into(),
        ));
    }

    let index: BootIndex = serde_json::from_slice(&index_bytes).map_err(boot_format)?;
    let selected = index.select(std::env::consts::ARCH).map_err(boot_format)?;
    let manifest_bytes = read_cached_file(directory, "manifest.json").await?;
    super::registry::verify_bytes(&manifest_bytes, &selected.digest, Some(selected.size))?;
    let manifest: BootManifest = serde_json::from_slice(&manifest_bytes).map_err(boot_format)?;
    let configuration_bytes = read_cached_file(directory, "boot.json").await?;
    super::registry::verify_bytes(
        &configuration_bytes,
        &manifest.config.digest,
        Some(manifest.config.size),
    )?;
    let configuration: BootConfiguration =
        serde_json::from_slice(&configuration_bytes).map_err(boot_format)?;
    manifest.validate(&configuration).map_err(boot_format)?;

    for (name, _) in payloads(&configuration) {
        require_regular_file(&directory.join(name)).await?;
    }

    verify_files(directory, &configuration).await?;

    Ok((
        key,
        BootMetadata {
            manifest_digest: selected.digest.clone(),
            configuration,
            index_bytes,
            manifest_bytes,
            configuration_bytes,
            signature,
        },
        trust.fingerprint,
    ))
}

/// Reads the bounded proof shared by cache restoration and warm trust checks.
async fn read_signature(directory: &Path) -> ImageResult<(Vec<u8>, Vec<u8>)> {
    let index = read_cached_file(directory, "index.json").await?;
    let signature = read_cached_file(directory, "signature.json").await?;

    Ok((index, signature))
}

/// Reads cached metadata only from regular files in the verified entry directory.
async fn read_cached_file(directory: &Path, name: &str) -> ImageResult<Vec<u8>> {
    let path = directory.join(name);
    require_regular_file(&path).await?;

    super::read_file(&path, MAX_METADATA_BYTES)
        .await
        .map_err(boot_io)
}

/// Prevents cache verification from following links or blocking on special files.
async fn require_regular_file(path: &Path) -> ImageResult<()> {
    let metadata = tokio::fs::symlink_metadata(path).await.map_err(boot_io)?;
    if !metadata.is_file() {
        return Err(ImageError::Verification(
            "boot cache entry contains a non-regular file".into(),
        ));
    }

    Ok(())
}

/// Charges rejected files using filesystem sizes because their descriptors are untrusted.
async fn rejected_bytes(path: PathBuf) -> ImageResult<u64> {
    tokio::task::spawn_blocking(move || {
        let mut paths = vec![path];
        let mut bytes = 0u64;

        while let Some(path) = paths.pop() {
            let metadata = std::fs::symlink_metadata(&path).map_err(boot_io)?;
            if metadata.is_dir() {
                for entry in std::fs::read_dir(path).map_err(boot_io)? {
                    paths.push(entry.map_err(boot_io)?.path());
                }
            } else {
                bytes = bytes.checked_add(metadata.len()).ok_or_else(|| {
                    ImageError::Limit("rejected boot storage accounting overflow".into())
                })?;
            }
        }

        Ok(bytes)
    })
    .await
    .map_err(|_| ImageError::Preparation("rejected boot accounting task stopped".into()))?
}

/// Removes a rejected entry without following symlinks outside the boot cache.
fn remove_rejected(path: &Path) -> std::io::Result<()> {
    let result = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(error) => Err(error),
    };

    match result {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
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
fn check_selected(prepared: Arc<BootFiles>, expected: &str) -> ImageResult<Arc<BootFiles>> {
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
