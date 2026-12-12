use std::collections::BTreeMap;
use std::error::Error;
use std::sync::Arc;

use futures::TryStreamExt;
use oci_client::client::{ClientConfig, ClientProtocol};
use oci_client::manifest::OciDescriptor;
use oci_client::secrets::RegistryAuth as OciAuth;
use oci_client::{Client, Reference};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use super::cache::{SnapshotConfig, SnapshotSource};
use super::config::ImagesConfig;
use super::transport::RegistryTransport;
use super::{ImageError, ImageResult};
use crate::runtime::registry_auth::RegistryAuth;
use crate::secrets::crypto::SecretKeyring;

const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
pub(super) const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";

pub(super) const ACCEPTED_MANIFESTS: &[&str] = &[
    OCI_INDEX,
    OCI_MANIFEST,
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

/// Expected artifact identity checked against downloaded bytes before constructing a local layout.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    #[serde(default)]
    pub platform: Option<Platform>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub artifact_type: Option<String>,
}

/// Index platform names are normalized before they enter workload assignments.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub(super) struct Platform {
    pub os: String,
    pub architecture: String,
    #[serde(default)]
    pub variant: Option<String>,
}

/// Only the OCI fields used by admission and filesystem preparation are retained.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Manifest {
    pub schema_version: u32,
    pub media_type: Option<String>,
    #[serde(default)]
    pub manifests: Vec<Descriptor>,
    pub config: Option<Descriptor>,
    #[serde(default)]
    pub layers: Vec<Descriptor>,
    pub subject: Option<Descriptor>,
    pub artifact_type: Option<String>,
    #[serde(default)]
    pub annotations: BTreeMap<String, String>,
}

/// Source image metadata remains private to image preparation rather than entering gossip.
pub(super) struct ImageManifest {
    pub digest: String,
    pub manifest: Manifest,
    pub content: ImageContent,
    pub architecture: String,
}

/// Container layers need an OCI layout. A snapshot already holds a complete
/// filesystem and must never be unpacked as an archive.
pub(super) enum ImageContent {
    Container(Vec<u8>),
    Snapshot(Box<SnapshotConfig>),
}

impl ImageManifest {
    /// Check the process and required mount targets against the child's
    /// request. The parent's mounts never travel with a published disk.
    pub(super) fn validate_microvm<N>(
        &self,
        execution: &crate::workload::types::ExecutionSpec<N>,
    ) -> ImageResult<()> {
        #[derive(Deserialize)]
        struct Configuration {
            config: Option<crate::images::preparation::ImageConfiguration>,
        }

        let missing = |target: &String| {
            !execution
                .volumes
                .iter()
                .any(|mount| mount.target == *target)
        };
        let missing_mount = match &self.content {
            ImageContent::Snapshot(config) => {
                config.process.arguments(&execution.command).map_err(|_| {
                    ImageError::Unsupported("snapshot has no process command".into())
                })?;

                config.process.declared_volumes.iter().any(missing)
            }
            ImageContent::Container(bytes) => {
                for layer in &self.manifest.layers {
                    canonical_layer_type(&layer.media_type)?;
                }

                let configuration: Configuration = serde_json::from_slice(bytes)
                    .map_err(|_| ImageError::Verification("image configuration encoding".into()))?;
                let configuration = configuration.config.unwrap_or_default();
                configuration.validate_microvm().map_err(|_| {
                    ImageError::Unsupported("image process or health-check configuration".into())
                })?;

                configuration.volumes.keys().any(missing)
            }
        };

        if missing_mount {
            return Err(ImageError::Unsupported(
                "image volume declarations require explicit workload volume mounts".into(),
            ));
        }

        Ok(())
    }
}

/// A fresh session prevents one submission's cached login from authorizing another submission.
pub(crate) struct RegistrySession {
    pub reference: Reference,
    pub client: Client,
    auth: OciAuth,
    pub(super) snapshot_keys: Option<SecretKeyring>,
    limits: Arc<ImagesConfig>,
    pub verification_limiter: Arc<Semaphore>,
}

/// Chooses registry behavior for a new submission, workload pull, or image import.
pub(super) enum RegistryUse {
    Admission,
    Pull,
    Import,
}

impl RegistrySession {
    /// Lets the OCI client fetch `cluster://` images through Mantissa's peer
    /// connections. The image service can use this even with HTTPS disabled.
    pub(super) fn from_managed_registry(
        source: super::reference::ManagedReference<'_>,
        registry: crate::server::registry_cluster::RegistryCluster,
        limits: Arc<ImagesConfig>,
        transfers: Arc<Semaphore>,
        usage: RegistryUse,
    ) -> Self {
        let reference = source.with_internal_registry_address();
        let repository = source.repository.to_owned();
        let admission = matches!(usage, RegistryUse::Admission);
        let client_limits = limits.clone();
        let client_transfers = transfers.clone();
        let client = Client::new_with_transport(
            ClientConfig {
                platform_resolver: None,
                ..Default::default()
            },
            tower::service_fn(move |request| {
                let registry = registry.clone();
                let repository = repository.clone();
                let limits = client_limits.clone();
                let transfers = client_transfers.clone();
                async move {
                    super::transport::send_managed_registry_request(
                        &registry,
                        &repository,
                        request,
                        limits,
                        transfers,
                        admission,
                    )
                    .await
                }
            }),
        );

        Self {
            reference,
            client,
            auth: OciAuth::Anonymous,
            limits,
            verification_limiter: transfers,
            snapshot_keys: None,
        }
    }

    /// Reads the original manifest bytes and checks their digest before import.
    /// Keeping the bytes intact preserves signatures attached to that digest.
    pub(crate) async fn read_upstream_manifest(
        &self,
        reference: &Reference,
    ) -> ImageResult<(mantissa_registry::Descriptor, bytes::Bytes)> {
        let (raw, digest) = self
            .client
            .pull_manifest_raw(reference, &self.auth, ACCEPTED_MANIFESTS)
            .await
            .map_err(registry_error)?;
        if raw.len() as u64 > self.limits.max_manifest_bytes {
            return Err(ImageError::Limit("manifest bytes".into()));
        }
        verify_bytes(&raw, &digest, None)?;
        if reference
            .digest()
            .is_some_and(|expected| expected != digest)
        {
            return Err(ImageError::Verification("upstream manifest digest".into()));
        }

        let document: Manifest = serde_json::from_slice(&raw)
            .map_err(|_| ImageError::Verification("invalid upstream manifest JSON".into()))?;
        let media_type = document.media_type.unwrap_or_else(|| {
            if document.config.is_some() {
                OCI_MANIFEST.to_owned()
            } else {
                OCI_INDEX.to_owned()
            }
        });
        let descriptor = mantissa_registry::Descriptor {
            media_type,
            digest,
            size: raw.len() as u64,
        };

        Ok((descriptor, raw))
    }

    /// Downloads a layer or config to the temporary import directory and checks
    /// it against the digest and size declared by the manifest.
    pub(crate) async fn download_upstream_blob(
        &self,
        descriptor: mantissa_registry::Descriptor,
        path: &std::path::Path,
        progress: impl AsyncFnMut(u64),
    ) -> ImageResult<()> {
        let descriptor = Descriptor {
            media_type: descriptor.media_type,
            digest: descriptor.digest,
            size: descriptor.size,
            ..Default::default()
        };

        self.download_with_progress(&descriptor, path, progress)
            .await
    }

    /// Delegates OCI requests to the pinned client and marks manifest checks for new workloads.
    pub(super) async fn open(
        source: &str,
        credentials: Option<&RegistryAuth>,
        limits: Arc<ImagesConfig>,
        transfers: Arc<Semaphore>,
        usage: RegistryUse,
    ) -> ImageResult<Self> {
        let reference: Reference = source
            .parse()
            .map_err(|_| ImageError::Unsupported("invalid OCI image reference".into()))?;
        if let Some(auth) = credentials {
            auth.validate_image(source).map_err(|_| {
                ImageError::Authorization("credentials do not match the image registry".into())
            })?;
            if auth.identity_token.is_some() && auth.registry_token.is_none() {
                return Err(ImageError::Unsupported(
                    "registry identity refresh tokens require client support. \
                     Use Basic credentials or a registry access token"
                        .into(),
                ));
            }
        }

        let configuration = limits
            .registries
            .get(reference.registry())
            .or_else(|| limits.registries.get(reference.resolve_registry()))
            .cloned()
            .unwrap_or_default();
        let transport = RegistryTransport::new(
            reference.resolve_registry(),
            &configuration,
            limits.clone(),
            transfers.clone(),
        )
        .await?;
        let transport = match usage {
            RegistryUse::Admission => transport.for_admission(),
            RegistryUse::Pull => transport,
            RegistryUse::Import => transport.for_import(),
        };

        let client_configuration = ClientConfig {
            protocol: if configuration.allow_http {
                ClientProtocol::Http
            } else {
                ClientProtocol::Https
            },
            platform_resolver: None,
            ..Default::default()
        };
        let client = Client::new_with_transport(
            client_configuration,
            tower::service_fn(move |request| {
                let transport = transport.clone();
                async move { transport.send(request).await }
            }),
        );

        let auth = match credentials {
            Some(auth) if auth.registry_token.is_some() => {
                OciAuth::Bearer(auth.registry_token.clone().unwrap_or_default())
            }
            Some(auth) => OciAuth::Basic(
                auth.username.clone().unwrap_or_default(),
                auth.password.clone().unwrap_or_default(),
            ),
            None => OciAuth::Anonymous,
        };

        Ok(Self {
            reference,
            client,
            auth,
            limits,
            verification_limiter: transfers,
            snapshot_keys: None,
        })
    }

    /// Fetches even a cached digest from the registry so acceptance proves current repository access.
    pub(super) async fn resolve(&self) -> ImageResult<(String, Vec<ImageManifest>, Vec<u8>)> {
        let (root, digest, raw) = self.manifest(&self.reference, None).await?;
        if root.config.is_none() && (root.artifact_type.is_some() || self.snapshot_keys.is_some()) {
            return Err(ImageError::Unsupported("artifact index".into()));
        }

        super::signatures::verify(self, &digest, &raw, &self.limits.signatures).await?;

        let mut images = BTreeMap::new();
        if root.config.is_some() {
            let image = self.image_manifest(digest.clone(), root, None).await?;
            images.insert(image.architecture.clone(), image);
        } else {
            if root.manifests.len() > self.limits.max_platforms {
                return Err(ImageError::Limit("image index entries".into()));
            }

            for descriptor in root.manifests {
                let Some(platform) = &descriptor.platform else {
                    continue;
                };
                let Some(architecture) = supported_platform(platform) else {
                    continue;
                };

                validate_descriptor(&descriptor, self.limits.max_manifest_bytes)?;
                let reference = self.reference.clone_with_digest(descriptor.digest.clone());
                let (manifest, digest, _) = self.manifest(&reference, Some(&descriptor)).await?;
                let image = self
                    .image_manifest(digest, manifest, Some(architecture))
                    .await?;

                if images.insert(image.architecture.clone(), image).is_some() {
                    return Err(ImageError::Unsupported(
                        "ambiguous manifests for one Linux architecture".into(),
                    ));
                }
            }
        }

        if images.is_empty() {
            return Err(ImageError::Unsupported(
                "image has no supported Linux platform".into(),
            ));
        }

        Ok((digest, images.into_values().collect(), raw))
    }

    /// Verifies source bytes and descriptor sizes before decoding any manifest fields.
    pub(super) async fn manifest(
        &self,
        reference: &Reference,
        descriptor: Option<&Descriptor>,
    ) -> ImageResult<(Manifest, String, Vec<u8>)> {
        if let Some(descriptor) = descriptor {
            validate_descriptor(descriptor, self.limits.max_manifest_bytes)?;
        }

        let (raw, digest) = self
            .client
            .pull_manifest_raw(reference, &self.auth, ACCEPTED_MANIFESTS)
            .await
            .map_err(registry_error)?;

        if raw.len() as u64 > self.limits.max_manifest_bytes {
            return Err(ImageError::Limit("manifest bytes".into()));
        }
        verify_bytes(&raw, &digest, descriptor.map(|value| value.size))?;
        if descriptor.is_some_and(|expected| expected.digest != digest)
            || reference
                .digest()
                .is_some_and(|expected| expected != digest)
        {
            return Err(ImageError::Verification(
                "manifest descriptor digest".into(),
            ));
        }

        let manifest: Manifest = serde_json::from_slice(&raw)
            .map_err(|_| ImageError::Verification("invalid manifest JSON".into()))?;
        if manifest.schema_version != 2
            || !manifest
                .media_type
                .as_deref()
                .is_none_or(|value| ACCEPTED_MANIFESTS.contains(&value))
        {
            return Err(ImageError::Unsupported(
                "manifest media type or schema".into(),
            ));
        }
        if manifest.config.is_none() == manifest.manifests.is_empty() {
            return Err(ImageError::Unsupported(
                "nested index or incomplete image manifest".into(),
            ));
        }

        Ok((manifest, digest, raw.to_vec()))
    }

    /// Binds the index platform to its actual configuration and validates the layer budget.
    pub(super) async fn image_manifest(
        &self,
        digest: String,
        manifest: Manifest,
        expected_architecture: Option<&str>,
    ) -> ImageResult<ImageManifest> {
        if manifest.layers.len() > self.limits.max_layers {
            return Err(ImageError::Limit("image layer count".into()));
        }

        let mut compressed = 0u64;

        for layer in &manifest.layers {
            validate_descriptor(layer, self.limits.max_layer_bytes)?;
            compressed = compressed
                .checked_add(layer.size)
                .filter(|bytes| *bytes <= self.limits.max_compressed_bytes)
                .ok_or_else(|| ImageError::Limit("compressed image bytes".into()))?;
        }

        let descriptor = manifest
            .config
            .as_ref()
            .ok_or_else(|| ImageError::Unsupported("nested image index".into()))?;
        validate_descriptor(descriptor, self.limits.max_config_bytes)?;

        if manifest.artifact_type.is_some() {
            let (source, layer) = SnapshotSource::from_manifest(&manifest)?;
            let keys = self.snapshot_keys.as_ref().ok_or_else(|| {
                ImageError::Authorization(
                    "snapshot outside the cluster snapshot repositories".into(),
                )
            })?;
            let bytes = self.blob(descriptor, self.limits.max_config_bytes).await?;
            let config = source.open(keys, &bytes, layer, &self.limits)?;

            if expected_architecture.is_some_and(|expected| expected != config.architecture) {
                return Err(ImageError::Verification(
                    "snapshot architecture differs from assignment".into(),
                ));
            }

            return Ok(ImageManifest {
                digest,
                manifest,
                architecture: config.architecture.clone(),
                content: ImageContent::Snapshot(Box::new(config)),
            });
        }

        if self.snapshot_keys.is_some() {
            return Err(ImageError::Unsupported(
                "snapshot repository contains an ordinary image".into(),
            ));
        }

        if ![
            "application/vnd.oci.image.config.v1+json",
            "application/vnd.docker.container.image.v1+json",
        ]
        .contains(&descriptor.media_type.as_str())
        {
            return Err(ImageError::Unsupported(
                "image configuration media type".into(),
            ));
        }

        let configuration = self.blob(descriptor, self.limits.max_config_bytes).await?;
        let platform: Platform = serde_json::from_slice(&configuration)
            .map_err(|_| ImageError::Verification("invalid image configuration JSON".into()))?;

        #[derive(Deserialize)]
        struct Configuration {
            rootfs: Rootfs,
        }
        #[derive(Deserialize)]
        struct Rootfs {
            r#type: String,
            diff_ids: Vec<String>,
        }

        let root: Configuration = serde_json::from_slice(&configuration)
            .map_err(|_| ImageError::Verification("invalid image rootfs configuration".into()))?;
        if root.rootfs.r#type != "layers"
            || root.rootfs.diff_ids.len() != manifest.layers.len()
            || root
                .rootfs
                .diff_ids
                .iter()
                .any(|digest| crate::workload::execution::validate_digest(digest).is_err())
        {
            return Err(ImageError::Verification(
                "image layer diff-id configuration".into(),
            ));
        }

        let architecture = supported_platform(&platform).ok_or_else(|| {
            ImageError::Unsupported("non-Linux image or unsupported architecture variant".into())
        })?;
        if expected_architecture.is_some_and(|expected| expected != architecture) {
            return Err(ImageError::Verification(
                "index architecture differs from its image configuration".into(),
            ));
        }

        Ok(ImageManifest {
            digest,
            manifest,
            content: ImageContent::Container(configuration),
            architecture: architecture.into(),
        })
    }

    /// Collects only small configuration or signature blobs under their separate byte limit.
    pub(super) async fn blob(&self, descriptor: &Descriptor, limit: u64) -> ImageResult<Vec<u8>> {
        validate_descriptor(descriptor, limit)?;

        let mut bytes = Vec::new();
        let mut stream = self
            .client
            .pull_blob_stream(&self.reference, &sdk_descriptor(descriptor)?)
            .await
            .map_err(registry_error)?;

        while let Some(chunk) = stream.try_next().await.map_err(stream_error)? {
            if (bytes.len() as u64)
                .checked_add(chunk.len() as u64)
                .is_none_or(|size| size > descriptor.size)
            {
                return Err(ImageError::Limit("blob descriptor size".into()));
            }

            bytes.extend_from_slice(&chunk);
        }

        verify_bytes(&bytes, &descriptor.digest, Some(descriptor.size))?;

        Ok(bytes)
    }

    /// Downloads verified layer bytes without buffering an application layer in host memory.
    pub(super) async fn download(
        &self,
        descriptor: &Descriptor,
        path: &std::path::Path,
    ) -> ImageResult<()> {
        self.download_with_progress(descriptor, path, async |_| {})
            .await
    }

    /// Counts bytes written to the staging file before verifying the complete layer digest.
    async fn download_with_progress(
        &self,
        descriptor: &Descriptor,
        path: &std::path::Path,
        mut progress: impl AsyncFnMut(u64),
    ) -> ImageResult<()> {
        validate_descriptor(descriptor, self.limits.max_layer_bytes)?;

        let mut output = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .await
            .map_err(|error| ImageError::storage(error, "create layer staging file"))?;

        let mut stream = self
            .client
            .pull_blob_stream(&self.reference, &sdk_descriptor(descriptor)?)
            .await
            .map_err(registry_error)?;
        let mut received = 0u64;
        let mut digest = Sha256::new();

        while let Some(chunk) = stream.try_next().await.map_err(stream_error)? {
            received = received
                .checked_add(chunk.len() as u64)
                .filter(|size| *size <= descriptor.size)
                .ok_or_else(|| ImageError::Limit("layer descriptor size".into()))?;
            digest.update(&chunk);
            output
                .write_all(&chunk)
                .await
                .map_err(|error| ImageError::storage(error, "write downloaded image layer"))?;
            progress(received).await;
        }

        if received != descriptor.size
            || format!("sha256:{:x}", digest.finalize()) != descriptor.digest
        {
            return Err(ImageError::Verification(
                "downloaded layer digest or size".into(),
            ));
        }

        // Tokio reports buffered write errors through flush, even when fsync succeeds.
        output
            .flush()
            .await
            .map_err(|error| ImageError::storage(error, "finish downloaded image layer"))?;
        output
            .sync_all()
            .await
            .map_err(|error| ImageError::storage(error, "flush downloaded image layer"))?;

        Ok(())
    }
}

/// Names only platforms with the Linux ABI and architecture baseline the runtime supports.
pub(super) fn supported_platform(platform: &Platform) -> Option<&'static str> {
    if platform.os != "linux" {
        return None;
    }

    match (
        platform.architecture.as_str(),
        platform.variant.as_deref().unwrap_or_default(),
    ) {
        ("amd64" | "x86_64", "") => Some("x86_64"),
        ("arm64" | "aarch64", "" | "v8") => Some("aarch64"),
        _ => None,
    }
}

/// Converts Docker schema 2 layers to a local OCI layout without changing their source identity.
pub(super) fn canonical_layer_type(media_type: &str) -> ImageResult<&'static str> {
    match media_type {
        "application/vnd.oci.image.layer.v1.tar"
        | "application/vnd.docker.image.rootfs.diff.tar" => {
            Ok("application/vnd.oci.image.layer.v1.tar")
        }
        "application/vnd.oci.image.layer.v1.tar+gzip"
        | "application/vnd.docker.image.rootfs.diff.tar.gzip" => {
            Ok("application/vnd.oci.image.layer.v1.tar+gzip")
        }
        _ => Err(ImageError::Unsupported(
            "layer compression or distribution type".into(),
        )),
    }
}

/// Rejects external blob URLs and oversized descriptors before a transfer is admitted.
pub(super) fn validate_descriptor(descriptor: &Descriptor, limit: u64) -> ImageResult<()> {
    if !descriptor.urls.is_empty() {
        return Err(ImageError::Unsupported("external descriptor URLs".into()));
    }

    crate::workload::execution::validate_digest(&descriptor.digest)
        .map_err(|_| ImageError::Verification("descriptor digest".into()))?;
    if descriptor.size > limit {
        return Err(ImageError::Limit("descriptor bytes".into()));
    }

    Ok(())
}

/// Supplies descriptors to the upstream client with external fallback URLs deliberately absent.
fn sdk_descriptor(descriptor: &Descriptor) -> ImageResult<OciDescriptor> {
    Ok(OciDescriptor {
        media_type: descriptor.media_type.clone(),
        digest: descriptor.digest.clone(),
        size: i64::try_from(descriptor.size)
            .map_err(|_| ImageError::Limit("descriptor bytes".into()))?,
        ..Default::default()
    })
}

/// Checks both descriptor properties before bytes can become a cache entry or execution identity.
pub(super) fn verify_bytes(bytes: &[u8], digest: &str, size: Option<u64>) -> ImageResult<()> {
    if size.is_some_and(|size| size != bytes.len() as u64)
        || format!("sha256:{:x}", Sha256::digest(bytes)) != digest
    {
        return Err(ImageError::Verification(
            "content digest or descriptor size".into(),
        ));
    }

    Ok(())
}

/// Removes response bodies and URLs from errors while preserving actionable retry classification.
pub(super) fn registry_error(error: oci_client::errors::OciDistributionError) -> ImageError {
    let mut cause: Option<&(dyn Error + 'static)> = Some(&error);

    while let Some(source) = cause {
        if let Some(error) = source.downcast_ref::<ImageError>() {
            return error.clone();
        }
        cause = source.source();
    }

    use oci_client::errors::OciDistributionError as OciError;

    match error {
        OciError::AuthenticationFailure(_)
        | OciError::UnauthorizedError { .. }
        | OciError::RegistryError { .. } => {
            ImageError::Authorization("repository access denied".into())
        }
        OciError::ServerError { code, .. } if code == 429 || code >= 500 => {
            ImageError::Transport(format!("registry HTTP {code}"))
        }
        OciError::RequestError(_) | OciError::IoError(_) => {
            ImageError::Transport("registry request interrupted".into())
        }
        OciError::DigestError(_) => ImageError::Verification("registry content digest".into()),
        _ => ImageError::Unsupported("registry rejected the image request".into()),
    }
}

/// Preserves failed digest and size checks reported at EOF by the streaming client.
fn stream_error(error: std::io::Error) -> ImageError {
    let mut cause: Option<&(dyn Error + 'static)> = Some(&error);

    while let Some(source) = cause {
        if let Some(error) = source.downcast_ref::<ImageError>() {
            return error.clone();
        }
        if source
            .downcast_ref::<oci_client::errors::DigestError>()
            .is_some()
        {
            return ImageError::Verification("streamed layer digest".into());
        }
        cause = source.source();
    }

    ImageError::Transport("registry blob stream interrupted".into())
}
