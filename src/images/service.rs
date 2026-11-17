use std::sync::Arc;
use std::time::Duration;

use mantissa_store::database::Database;
use tokio::sync::{OnceCell, Semaphore};
use tokio_util::sync::CancellationToken;

use crate::config::MicrovmRuntimeConfig;
use crate::runtime::records::PreparedImage;
use crate::runtime::registry_auth::RegistryAuth;
use crate::workload::execution::{ImagePlatformManifest, ResolvedExecution};
use crate::workload::model::ExecutionPlatform;
use crate::workload::types::ExecutionSpec;

use super::cache::DiskCache;
use super::config::ImagesConfig;
use super::registry::RegistrySession;
use super::{ImageError, ImageOwner, ImageResult};

/// Shared image admission and preparation used by every controller on this node.
pub struct ImageService {
    configuration: Arc<ImagesConfig>,
    runtime: MicrovmRuntimeConfig,
    database: Option<Arc<Database>>,
    transfers: Arc<Semaphore>,
    submissions: Arc<Semaphore>,
    cache: OnceCell<Arc<DiskCache>>,
    boot_cache: OnceCell<Arc<super::boot::BootCache>>,
    #[cfg(any(test, feature = "testkit"))]
    test_images: bool,
}

impl ImageService {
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
            database,
            cache: OnceCell::new(),
            boot_cache: OnceCell::new(),
            #[cfg(any(test, feature = "testkit"))]
            test_images: false,
        }
    }

    /// Explicit test fixtures can use synthetic image names without contacting public registries.
    #[cfg(any(test, feature = "testkit"))]
    pub fn test_images() -> Arc<Self> {
        let mut service = Self::new(
            ImagesConfig::default(),
            MicrovmRuntimeConfig::default(),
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

    /// Authorizes each new execution revision even when another execution has already cached it.
    pub(crate) async fn resolve_new<N>(
        &self,
        execution: &mut ExecutionSpec<N>,
        platform: ExecutionPlatform,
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

        let boot = if platform == ExecutionPlatform::MicroVm {
            Some(
                self.runtime
                    .boot_bundle
                    .as_deref()
                    .and_then(|reference| {
                        reference
                            .rsplit_once('@')
                            .map(|(_, digest)| digest.to_string())
                    })
                    .ok_or_else(|| {
                        ImageError::Unsupported(
                            "microVM execution requires an approved boot bundle".into(),
                        )
                    })?,
            )
        } else {
            None
        };

        let credentials = self.credentials(&execution.image, credentials).await?;
        let resolution = async {
            let mut attempts = 0u32;

            loop {
                let session = RegistrySession::new(
                    &execution.image,
                    credentials.as_ref(),
                    self.configuration.clone(),
                    self.transfers.clone(),
                )
                .await?;

                match session.resolve().await {
                    Ok(result) => return Ok(result),
                    Err(error) if error.retryable() && attempts < 2 => {
                        attempts += 1;
                        tokio::time::sleep(Duration::from_millis(100 * (1 << attempts))).await;
                    }
                    Err(error) => return Err(error),
                }
            }
        };

        let (digest, images, _) = tokio::time::timeout(
            Duration::from_secs(self.configuration.deadline_secs),
            resolution,
        )
        .await
        .map_err(|_| ImageError::Transport("image authorization deadline exceeded".into()))??;

        if platform == ExecutionPlatform::MicroVm {
            #[derive(serde::Deserialize)]
            struct Configuration {
                config: Option<crate::images::preparation::ImageConfiguration>,
            }

            for image in &images {
                for layer in &image.manifest.layers {
                    super::registry::canonical_layer_type(&layer.media_type)?;
                }

                let configuration: Configuration = serde_json::from_slice(&image.configuration)
                    .map_err(|_| ImageError::Verification("image configuration encoding".into()))?;
                let configuration = configuration.config.unwrap_or_default();
                configuration.validate_microvm().map_err(|_| {
                    ImageError::Unsupported("image process or health-check configuration".into())
                })?;

                if configuration.volumes.keys().any(|target| {
                    !execution
                        .volumes
                        .iter()
                        .any(|mount| mount.target == *target)
                }) {
                    return Err(ImageError::Unsupported(
                        "image volume declarations require explicit workload volume mounts".into(),
                    ));
                }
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

        if platform == ExecutionPlatform::MicroVm {
            let source = self.runtime.boot_bundle.as_deref().ok_or_else(|| {
                ImageError::Unsupported("microVM boot bundle is not configured".into())
            })?;
            let session = self.boot_session(source).await?;
            tokio::time::timeout(
                Duration::from_secs(self.configuration.deadline_secs),
                super::boot::resolve_platforms(
                    &session,
                    &self.runtime.boot_signatures,
                    &mut platforms,
                ),
            )
            .await
            .map_err(|_| ImageError::Transport("boot authorization deadline exceeded".into()))??;
        }

        let resolved = ResolvedExecution {
            source_reference: execution.image.clone(),
            image_digest: digest,
            boot_bundle_digest: boot,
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

        Ok(cache.cached(&platform.manifest_digest, &platform.architecture))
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
        if let Some(image) = cache.cached(&platform.manifest_digest, &platform.architecture) {
            return Ok(image);
        }

        let credentials = self
            .credentials(&resolved.source_reference, credentials)
            .await?;
        let session = RegistrySession::new(
            &resolved.source_reference,
            credentials.as_ref(),
            self.configuration.clone(),
            self.transfers.clone(),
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
    ) -> ImageResult<PreparedImage> {
        self.disk_cache()
            .await?
            .private_copy(owner, base, &CancellationToken::new())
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

    /// Selects only the boot files saved with this workload's architecture assignment.
    pub(crate) async fn prepare_boot(
        &self,
        index_digest: &str,
        manifest_digest: &str,
    ) -> ImageResult<Arc<super::PreparedBoot>> {
        let cache = self.boot_cache().await?;

        if let Some(prepared) = cache.cached(index_digest, manifest_digest)? {
            return Ok(prepared);
        }

        let configured = self.runtime.boot_bundle.as_deref().ok_or_else(|| {
            ImageError::Unsupported("microVM boot bundle is not configured".into())
        })?;
        let reference: oci_client::Reference = configured
            .parse()
            .map_err(|_| ImageError::Unsupported("invalid configured boot reference".into()))?;
        let source = reference.clone_with_digest(index_digest.to_owned()).whole();
        let session = self.boot_session(&source).await?;

        tokio::time::timeout(
            Duration::from_secs(self.configuration.deadline_secs),
            cache.prepare(session, manifest_digest),
        )
        .await
        .map_err(|_| ImageError::Transport("boot download deadline exceeded".into()))?
    }

    /// Restores boot and application storage charges before runtime recovery admits new work.
    pub(crate) async fn restore_runtime_images(&self) -> ImageResult<()> {
        self.boot_cache().await?;

        Ok(())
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
                    self.runtime.boot_signatures.clone(),
                    self.configuration.max_waiters,
                )
                .await
            })
            .await
            .cloned()
    }

    /// Uses operator boot credentials independently of the workload's application login.
    async fn boot_session(&self, source: &str) -> ImageResult<RegistrySession> {
        let default_path = super::credentials::config_path();
        let path = self
            .runtime
            .boot_credentials
            .as_deref()
            .or(default_path.as_deref());
        let credentials = super::credentials::resolve(path, source)
            .await
            .map_err(|_| ImageError::Authorization("node boot credential lookup failed".into()))?;

        RegistrySession::new(
            source,
            credentials.as_ref(),
            self.configuration.clone(),
            self.transfers.clone(),
        )
        .await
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
