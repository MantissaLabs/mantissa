mod guest;

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use mantissa_store::database::Database;
use tokio::sync::{OnceCell, RwLock, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::config::MicrovmRuntimeConfig;
use crate::runtime::records::PreparedImage;
use crate::runtime::registry_auth::RegistryAuth;
use crate::secrets::crypto::SecretKeyring;
use crate::server::registry_cluster::RegistryCluster;
use crate::store::replicated::registry_catalog::RegistryCatalog;
use crate::workload::execution::{
    ImagePlatformManifest, ResolvedExecution, normalize_boot_reference, validate_boot_reference,
};
use crate::workload::model::ExecutionPlatform;
use crate::workload::types::ExecutionSpec;

use super::cache::DiskCache;
use super::config::ImagesConfig;
use super::reference::ManagedReference;
use super::registry::{RegistrySession, RegistryUse};
use super::signatures::BootTrust;
use super::{ImageError, ImageOwner, ImageResult, SessionDisk};

/// Only the agent controller can admit a published disk. Other callers
/// resolve ordinary container images for their requested runtime.
#[derive(Clone, Copy)]
pub(crate) enum ImageTarget {
    Workload(ExecutionPlatform),
    SandboxedAgent,
}

impl From<ExecutionPlatform> for ImageTarget {
    /// A runtime choice alone never grants access to published agent disks.
    fn from(platform: ExecutionPlatform) -> Self {
        Self::Workload(platform)
    }
}

/// The image service can open encrypted snapshots only in its own cluster.
/// The registry still handles ciphertext without receiving the keyring.
struct ManagedRegistry {
    registry: RegistryCluster,
    keys: Arc<RwLock<SecretKeyring>>,
}

/// Shared image admission and preparation used by every controller on this node.
pub struct ImageService {
    configuration: Arc<ImagesConfig>,
    runtime: MicrovmRuntimeConfig,
    managed_registry: OnceLock<ManagedRegistry>,
    guest_approval_catalog: OnceLock<RegistryCatalog>,
    database: Option<Arc<Database>>,
    transfers: Arc<Semaphore>,
    submissions: Arc<Semaphore>,
    cache: OnceCell<Arc<DiskCache>>,
    boot_owners: Arc<super::boot::BootOwners>,
    boot_cache: OnceCell<Arc<super::boot::BootCache>>,
    #[cfg(any(test, feature = "testkit"))]
    test_images: bool,
}

impl ImageService {
    /// Opens the source registry for an image import using the daemon's login.
    pub(crate) async fn open_upstream_import_session(
        &self,
        source: &str,
    ) -> ImageResult<RegistrySession> {
        let credentials = self.credentials(source, None).await?;

        RegistrySession::open(
            source,
            credentials.as_ref(),
            self.configuration.clone(),
            self.transfers.clone(),
            RegistryUse::Import,
        )
        .await
    }

    /// Leaves cache and worker creation lazy so OCI-only nodes need no preparation privileges.
    pub fn new(
        configuration: ImagesConfig,
        runtime: MicrovmRuntimeConfig,
        database: Option<Arc<Database>>,
    ) -> Self {
        Self {
            transfers: Arc::new(Semaphore::new(configuration.max_transfers)),
            submissions: Arc::new(Semaphore::new(configuration.max_waiters)),
            configuration: Arc::new(configuration),
            runtime,
            managed_registry: OnceLock::new(),
            guest_approval_catalog: OnceLock::new(),
            database,
            cache: OnceCell::new(),
            boot_owners: Arc::default(),
            boot_cache: OnceCell::new(),
            #[cfg(any(test, feature = "testkit"))]
            test_images: false,
        }
    }

    /// Connects the image service to the registry during startup so it can
    /// send `cluster://` requests to image holders.
    pub(crate) fn set_managed_registry(
        &self,
        registry: RegistryCluster,
        keys: Arc<RwLock<SecretKeyring>>,
    ) {
        let _ = self
            .managed_registry
            .set(ManagedRegistry { registry, keys });
    }

    /// Lets Firecracker read saved approvals while reopening its boot cache
    /// at startup, before the peer service is connected.
    pub(crate) fn set_guest_approval_catalog(&self, catalog: RegistryCatalog) {
        let _ = self.guest_approval_catalog.set(catalog);
    }

    /// Converts a `cluster://` reference to the worker's HTTPS registry address
    /// before handing it to Docker. External OCI references already have an address.
    pub(crate) fn docker_pull_reference(&self, source: &str) -> ImageResult<String> {
        let Some(reference) = managed_reference(source)? else {
            return Ok(source.to_owned());
        };
        if uses_remote_docker() {
            let advertised = crate::config::global_config()
                .registry
                .and_then(|listener| listener.advertised_url);
            if advertised.is_none() {
                return Err(ImageError::Unsupported(
                    "a remote Docker Engine needs registry.advertised_url to pull cluster images"
                        .into(),
                ));
            }
        }
        let registry = self
            .managed_registry()?
            .registry
            .docker_registry_address()
            .map_err(|error| ImageError::Unsupported(error.to_string()))?;

        Ok(reference.at_registry(registry).whole())
    }

    /// Gives Docker a temporary login that can only pull the requested
    /// `cluster://` repository. The caller handles external registry secrets.
    pub(crate) fn issue_managed_docker_pull_credentials(
        &self,
        source: &str,
    ) -> ImageResult<Option<RegistryAuth>> {
        let Some(reference) = managed_reference(source)? else {
            return Ok(None);
        };

        self.managed_registry()?
            .registry
            .issue_docker_pull_credentials(reference.repository)
            .map(Some)
            .map_err(|error| ImageError::Authorization(error.to_string()))
    }

    /// Explicit test fixtures can use synthetic image names without contacting public registries.
    #[cfg(any(test, feature = "testkit"))]
    pub fn test_images() -> Arc<Self> {
        // Synthetic images have no disk store. A privileged test must never
        // acquire the host daemon's Firecracker directories by accident.
        let mut service = Self::new(
            ImagesConfig::default(),
            MicrovmRuntimeConfig {
                enabled: false,
                ..Default::default()
            },
            None,
        );
        service.test_images = true;

        Arc::new(service)
    }

    /// Identifies fixtures which intentionally exercise scheduling without real OCI artifacts.
    pub(crate) fn requires_resolution(&self) -> bool {
        #[cfg(any(test, feature = "testkit"))]
        if self.test_images {
            return false;
        }

        true
    }

    /// Register Firecracker with the same boot bundle and storage paths
    /// that the image service uses to resolve and prepare its disks.
    pub(crate) fn microvm_config(&self) -> &MicrovmRuntimeConfig {
        &self.runtime
    }

    /// Verify that the worker can find umoci and mke2fs before it creates
    /// directories or configures cgroups for Firecracker.
    #[cfg(target_os = "linux")]
    pub(crate) fn check_preparation_tools(&self) -> ImageResult<()> {
        super::worker::tool_path(&self.configuration.umoci)?;
        super::worker::tool_path(&self.configuration.mke2fs)?;

        Ok(())
    }

    /// Exposes the configured guest to retirement checks before it has any workload references.
    pub(crate) fn approved_boot_bundle(&self) -> Option<&str> {
        self.runtime.boot_bundle.as_deref()
    }

    /// Authorizes each new execution revision even when another execution has already cached it.
    pub(crate) async fn resolve_new<N>(
        &self,
        execution: &mut ExecutionSpec<N>,
        target: impl Into<ImageTarget>,
        credentials: Option<RegistryAuth>,
    ) -> ImageResult<()> {
        execution.resolved_execution = None;
        if !self.requires_resolution() {
            return Ok(());
        }

        let _submission = self
            .submissions
            .clone()
            .try_acquire_owned()
            .map_err(|_| ImageError::Capacity("image submission queue is full".into()))?;

        let managed = managed_reference(&execution.image)?;
        let target = target.into();
        let snapshot_repository = managed.is_some_and(ManagedReference::is_snapshot_repository);
        if snapshot_repository && !matches!(target, ImageTarget::SandboxedAgent) {
            return Err(ImageError::Authorization(
                "snapshots require a local admin submitting a sandboxed Firecracker agent".into(),
            ));
        }

        let platform = match target {
            ImageTarget::Workload(platform) => platform,
            ImageTarget::SandboxedAgent => ExecutionPlatform::MicroVm,
        };
        let boot_reference = if platform == ExecutionPlatform::MicroVm {
            Some(self.selected_guest_reference(execution.gpu.count > 0)?)
        } else {
            None
        };

        let credentials = self.credentials(&execution.image, credentials).await?;
        let resolution = async {
            let mut attempts = 0u32;

            loop {
                let session = self
                    .application_session(
                        &execution.image,
                        credentials.as_ref(),
                        RegistryUse::Admission,
                    )
                    .await?;

                match session.resolve().await {
                    Ok((digest, images, _)) => {
                        if let Some(reference) = managed {
                            return Ok((reference.pin(&digest), digest, images));
                        }
                        let source = oci_client::Reference::with_digest(
                            session.reference.registry().to_ascii_lowercase(),
                            session.reference.repository().to_owned(),
                            digest.clone(),
                        );
                        return Ok((source.whole(), digest, images));
                    }
                    Err(error) if error.retryable() && attempts < 2 => {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(100 * (1 << attempts))).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        let (source_reference, digest, images) = tokio::time::timeout(
            Duration::from_secs(self.configuration.deadline_secs),
            resolution,
        )
        .await
        .map_err(|_| ImageError::Transport("image authorization deadline exceeded".into()))??;

        if platform == ExecutionPlatform::MicroVm {
            for image in &images {
                image.validate_microvm(execution)?;
            }
        }

        let mut platforms: Vec<_> = images
            .into_iter()
            .map(|image| ImagePlatformManifest {
                architecture: image.architecture,
                manifest_digest: image.digest,
                boot_manifest_digest: None,
            })
            .collect();

        if let Some(source) = &boot_reference {
            let session = self.boot_session(source, RegistryUse::Admission).await?;
            let trust = self.trust_for_boot(source).await?;
            tokio::time::timeout(
                Duration::from_secs(self.configuration.deadline_secs),
                super::boot::resolve_platforms(
                    &session,
                    &trust,
                    &mut platforms,
                    execution.gpu.count > 0 && execution.sandbox_policy.is_some(),
                ),
            )
            .await
            .map_err(|_| ImageError::Transport("boot authorization deadline exceeded".into()))??;
        }

        let resolved = ResolvedExecution {
            source_reference,
            image_digest: digest,
            boot_bundle_reference: boot_reference,
            preparation_format: if platform == ExecutionPlatform::MicroVm {
                crate::images::preparation::PREPARATION_FORMAT
            } else {
                0
            },
            sandbox_policy: execution.sandbox_policy.clone(),
            image_platforms: platforms,
        };

        resolved
            .validate(platform == ExecutionPlatform::MicroVm)
            .map_err(|_| ImageError::Verification("resolved execution identity".into()))?;

        // Inspection and later turns must identify the accepted disk even
        // after its tag is removed. Retries compare the original submission.
        if snapshot_repository {
            execution.image = resolved.source_reference.clone();
        }

        execution.resolved_execution = Some(resolved);

        Ok(())
    }

    /// Allows an accepted execution to reuse bytes already delivered before a registry outage.
    pub(crate) async fn cached_application(
        &self,
        resolved: &ResolvedExecution,
    ) -> ImageResult<Option<PreparedImage>> {
        self.validate_preparation(resolved)?;
        let cache = self.disk_cache().await?;
        let platform = resolved
            .platform(std::env::consts::ARCH)
            .map_err(|_| ImageError::Unsupported("accepted image architecture".into()))?;

        cache
            .cached(&platform.manifest_digest, &platform.architecture)
            .await
    }

    /// Fetches only the saved platform manifest and builds its application disk on the executing node.
    pub(crate) async fn prepare_application(
        &self,
        resolved: &ResolvedExecution,
        credentials: Option<RegistryAuth>,
        progress: Option<tokio::sync::watch::Sender<super::cache::PreparationPhase>>,
    ) -> ImageResult<PreparedImage> {
        self.validate_preparation(resolved)?;
        let platform = resolved
            .platform(std::env::consts::ARCH)
            .map_err(|_| ImageError::Unsupported("accepted image architecture".into()))?;
        let cache = self.disk_cache().await?;
        if let Some(image) = cache
            .cached(&platform.manifest_digest, &platform.architecture)
            .await?
        {
            return Ok(image);
        }

        let credentials = self
            .credentials(&resolved.source_reference, credentials)
            .await?;
        let session = self
            .application_session(
                &resolved.source_reference,
                credentials.as_ref(),
                RegistryUse::Pull,
            )
            .await?;

        cache
            .prepare(
                platform.manifest_digest.clone(),
                platform.architecture.clone(),
                session,
                progress,
            )
            .await
    }

    /// Makes the per-launch writable disk only after the source cache entry is complete.
    pub(crate) async fn private_application(
        &self,
        owner: ImageOwner,
        base: &PreparedImage,
        session: Option<SessionDisk>,
    ) -> ImageResult<PreparedImage> {
        self.disk_cache()
            .await?
            .private_copy(owner, base, session, &CancellationToken::new())
            .await
    }

    /// Accepts only this node's verified read-only base before the backend allocates a private disk.
    pub(crate) async fn application_base(
        &self,
        offered: &PreparedImage,
    ) -> ImageResult<PreparedImage> {
        let cache = self.disk_cache().await?;
        let base = cache
            .cached(&offered.manifest_digest, &offered.architecture)
            .await?
            .filter(|base| !offered.is_private() && base.disk_path == offered.disk_path)
            .ok_or_else(|| {
                ImageError::Verification(
                    "runtime image is not a verified base in this node's cache".into(),
                )
            })?;

        Ok(base)
    }

    /// Reclaims private copies left before runtime ownership was saved, only during backend startup.
    pub(crate) async fn release_orphaned_applications(
        &self,
        owned: &std::collections::BTreeSet<uuid::Uuid>,
    ) -> ImageResult<()> {
        self.disk_cache().await?.release_orphans(owned).await
    }

    /// Transfer the stopped VM's disk before runtime cleanup can remove it.
    pub(crate) async fn retain_application(
        &self,
        id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<()> {
        self.disk_cache().await?.retain(id, owner).await
    }

    /// Confirm a clean exit when recovery finds the retained disk but no VM.
    pub(crate) async fn retained_session_disk(
        &self,
        session_id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<bool> {
        Ok(self.disk_cache().await?.retained(session_id, owner))
    }

    /// Verify a retained disk after the run has released its compute resources.
    pub async fn verify_session_disk(
        &self,
        session_id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<()> {
        self.disk_cache().await?.verify(session_id, owner).await
    }

    /// Pin the verified disk so cleanup cannot remove it while the
    /// controller checks whether the session still names this save.
    pub(crate) async fn pin_session_snapshot(
        &self,
        session_id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<super::cache::PinnedSnapshot> {
        self.disk_cache()
            .await?
            .pin_session_snapshot(session_id, owner)
    }

    /// Release a saved run once the session no longer needs it for restoration.
    pub async fn discard_session_disk(
        &self,
        session_id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<()> {
        self.disk_cache().await?.discard(session_id, owner).await
    }

    /// Releases a private disk after the backend has confirmed that its VM has exited.
    pub async fn release_application(&self, lease_id: uuid::Uuid) -> ImageResult<()> {
        self.disk_cache().await?.release(lease_id).await
    }

    /// Recovers a durable private-disk lease before a surviving VMM is adopted.
    pub(crate) async fn application_lease(
        &self,
        id: uuid::Uuid,
        owner: ImageOwner,
    ) -> ImageResult<PreparedImage> {
        self.disk_cache()
            .await?
            .application_lease(id, owner)
            .ok_or_else(|| {
                ImageError::Verification(
                    "runtime application disk lease is missing or incomplete".into(),
                )
            })
    }

    /// Gets the guest files for the digest saved with the workload. Downloads
    /// them from its approved repository when they are missing from the cache.
    pub(crate) async fn prepare_boot(
        &self,
        source: &str,
        manifest_digest: &str,
    ) -> ImageResult<super::PreparedBoot> {
        let index_digest = validated_boot_index_digest(source)?;
        let trust = self.trust_for_boot(source).await?;
        let cache = self.boot_cache().await?;

        let files = if let Some(files) =
            cache.cached(&index_digest, manifest_digest, &trust).await?
        {
            files
        } else {
            let download = async {
                let mut attempts = 0;

                loop {
                    let result = async {
                        let session = self.boot_session(source, RegistryUse::Pull).await?;
                        cache.prepare(session, manifest_digest, &trust).await
                    }
                    .await;

                    match result {
                        Err(error) if error.retryable() && attempts < 2 => {
                            attempts += 1;
                            tokio::time::sleep(Duration::from_millis(100 * (1 << attempts))).await;
                        }
                        result => return result,
                    }
                }
            };
            tokio::time::timeout(
                Duration::from_secs(self.configuration.deadline_secs),
                download,
            )
            .await
            .map_err(|_| ImageError::Transport("boot download deadline exceeded".into()))??
        };

        Ok(super::PreparedBoot {
            reference: source.into(),
            files,
        })
    }

    /// Checks the guest signature against the approved signer before each VM
    /// starts, including when it boots from cached files.
    #[cfg(target_os = "linux")]
    pub(crate) async fn verify_boot_approval(&self, boot: &super::PreparedBoot) -> ImageResult<()> {
        let index = validated_boot_index_digest(&boot.reference)?;
        let trust = self.trust_for_boot(&boot.reference).await?;

        boot.files
            .verify_cached_boot_signature(&index, &trust)
            .await
    }

    /// Restores boot and application storage charges before runtime recovery admits new work.
    pub(crate) async fn restore_runtime_images(&self) -> ImageResult<()> {
        self.boot_cache().await?;

        Ok(())
    }

    /// Holds a recovered launch's cache directory until its jail no longer mounts the files.
    #[cfg(target_os = "linux")]
    pub(crate) fn hold_boot(&self, source: &str) -> ImageResult<super::BootCachePin> {
        self.boot_owners.hold(&validated_boot_index_digest(source)?)
    }

    /// Reclaims rejected entries after the backend has restored all jail ownership records.
    #[cfg(target_os = "linux")]
    pub(crate) async fn cleanup_rejected_boots(&self) -> ImageResult<()> {
        if let Some(cache) = self.boot_cache.get() {
            cache.cleanup_rejected().await?;
        }

        Ok(())
    }

    /// Reports the node's shared image charge for recovery assertions.
    #[cfg(all(test, target_os = "linux", feature = "firecracker-tests"))]
    pub(crate) async fn reserved_storage_bytes(&self) -> ImageResult<u64> {
        Ok(self.disk_cache().await?.reserved_bytes())
    }

    /// Charges jail files to the same node budget as prepared disks and boot files.
    pub(crate) async fn reserve_runtime_storage(
        &self,
        bytes: u64,
        restoring: bool,
    ) -> ImageResult<crate::runtime::resources::RuntimeStorageReservation> {
        let cache = self.disk_cache().await?;

        if restoring {
            cache.restore_storage(bytes)
        } else {
            cache.reserve(bytes).await
        }
    }

    /// Keeps signed boot content under the same physical budget as application preparation.
    async fn boot_cache(&self) -> ImageResult<Arc<super::boot::BootCache>> {
        self.boot_cache
            .get_or_try_init(|| async {
                super::boot::BootCache::open(
                    self.runtime.cache_root.join("boot"),
                    self.disk_cache().await?,
                    self.boot_owners.clone(),
                    self,
                    self.configuration.max_waiters,
                )
                .await
            })
            .await
            .cloned()
    }

    /// Uses operator boot credentials independently of the workload's application login.
    async fn boot_session(&self, source: &str, usage: RegistryUse) -> ImageResult<RegistrySession> {
        if let Some(reference) = managed_reference(source)? {
            return self.open_managed_registry_session(reference, usage);
        }
        let default_path = super::credentials::config_path();
        let path = self
            .runtime
            .boot_credentials
            .as_deref()
            .or(default_path.as_deref());
        let credentials = super::credentials::resolve(path, source)
            .await
            .map_err(|_| ImageError::Authorization("node boot credential lookup failed".into()))?;

        RegistrySession::open(
            source,
            credentials.as_ref(),
            self.configuration.clone(),
            self.transfers.clone(),
            usage,
        )
        .await
    }

    /// Opens the registry named by the workload. A `cluster://` reference
    /// uses a peer connection, while an external image uses its registry login.
    async fn application_session(
        &self,
        source: &str,
        credentials: Option<&RegistryAuth>,
        usage: RegistryUse,
    ) -> ImageResult<RegistrySession> {
        if let Some(reference) = managed_reference(source)? {
            let mut session = self.open_managed_registry_session(reference, usage)?;

            // Only the reserved repository can carry an authenticated disk.
            // Neither external registries nor ordinary OCI pushes get this key.
            if reference.is_snapshot_repository() {
                session.snapshot_keys = Some(self.managed_registry()?.keys.read().await.clone());
            }

            return Ok(session);
        }

        RegistrySession::open(
            source,
            credentials,
            self.configuration.clone(),
            self.transfers.clone(),
            usage,
        )
        .await
    }

    /// Opens a session that fetches `cluster://` images from image holders
    /// over Mantissa peer connections.
    fn open_managed_registry_session(
        &self,
        reference: ManagedReference<'_>,
        usage: RegistryUse,
    ) -> ImageResult<RegistrySession> {
        Ok(RegistrySession::from_managed_registry(
            reference,
            self.managed_registry()?.registry.clone(),
            self.configuration.clone(),
            self.transfers.clone(),
            usage,
        ))
    }

    /// Returns the registry service required to resolve or pull a `cluster://` image.
    fn managed_registry(&self) -> ImageResult<&ManagedRegistry> {
        self.managed_registry
            .get()
            .ok_or_else(|| ImageError::Transport("managed registry is unavailable".into()))
    }

    /// Opens durable cache ownership before any later preparation can evict a base image.
    async fn disk_cache(&self) -> ImageResult<Arc<DiskCache>> {
        let database = self.database.clone().ok_or_else(|| {
            ImageError::Preparation("local image ownership store is unavailable".into())
        })?;

        self.cache
            .get_or_try_init(|| {
                DiskCache::open((*self.configuration).clone(), &self.runtime, database)
            })
            .await
            .cloned()
    }

    /// Prevents a saved execution from silently switching to a different disk preparation format.
    fn validate_preparation(&self, resolved: &ResolvedExecution) -> ImageResult<()> {
        resolved
            .validate(true)
            .map_err(|_| ImageError::Verification("saved application image choices".into()))?;
        if resolved.preparation_format != crate::images::preparation::PREPARATION_FORMAT {
            return Err(ImageError::Unsupported(
                "saved disk preparation format".into(),
            ));
        }

        Ok(())
    }

    /// Uses explicit workload credentials first, then node logins, and finally anonymous access.
    async fn credentials(
        &self,
        image: &str,
        credentials: Option<RegistryAuth>,
    ) -> ImageResult<Option<RegistryAuth>> {
        if managed_reference(image)?.is_some() {
            if credentials.is_some() {
                return Err(ImageError::Authorization(
                    "cluster images do not accept an external registry secret".into(),
                ));
            }

            return Ok(None);
        }

        if let Some(credentials) = credentials {
            credentials.validate_image(image).map_err(|_| {
                ImageError::Authorization(
                    "credentials do not match the application registry".into(),
                )
            })?;
            return Ok(Some(credentials));
        }

        super::credentials::resolve(super::credentials::config_path().as_deref(), image)
            .await
            .map_err(|_| ImageError::Authorization("node registry credential lookup failed".into()))
    }
}

/// Parses `cluster://` references and reports invalid ones as image errors.
fn managed_reference(source: &str) -> ImageResult<Option<ManagedReference<'_>>> {
    ManagedReference::parse(source).map_err(|error| ImageError::Unsupported(error.to_string()))
}

/// Checks whether Docker is on another host and needs an advertised
/// registry address to pull Mantissa images.
fn uses_remote_docker() -> bool {
    let configured =
        crate::config::oci_runtime_host().or_else(|| std::env::var("DOCKER_HOST").ok());
    let Some(uri) = configured.and_then(|host| host.parse::<http::Uri>().ok()) else {
        return false;
    };
    if !matches!(uri.scheme_str(), Some("http" | "https" | "tcp")) {
        return false;
    }
    let Some(host) = uri.host() else {
        return false;
    };
    if host == "localhost" {
        return false;
    }

    !host
        .trim_matches(['[', ']'])
        .parse::<std::net::IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

/// Reads the index identity only from an approved, normalized boot reference.
fn validated_boot_index_digest(source: &str) -> ImageResult<String> {
    validate_boot_reference(source).map_err(|error| ImageError::Verification(error.to_string()))?;
    super::reference::boot_reference_digest(source)
        .map_err(|error| ImageError::Verification(error.to_string()))
}
