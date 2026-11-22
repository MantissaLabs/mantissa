mod layout;
pub(super) mod upstream;

use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, StatusCode};
use mantissa_protocol::registry_capnp::{IMAGE_IMPORT_CHUNK_BYTES, image_import_source};
use mantissa_registry::{Digest, ManifestReference, validate_repository};
use tokio::io::AsyncWriteExt;
use tokio_util::io::{ReaderStream, SyncIoBridge};

use self::layout::{ImageLayout, ImportedManifest};
use super::RegistryCluster;
use super::placement::Lookup;
use super::publication::blob_destination;
use super::transport::PeerOperation;
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::RepositoryPlacement;

pub(super) const DURABLE_COPIES: &str = "mantissa-registry-copies";
const MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024 * 1024 + 16 * 1024 * 1024;

/// Reports the `cluster://` reference, digest, and number of saved image copies.
pub(crate) struct ImportedImage {
    pub reference: String,
    pub digest: Digest,
    pub copies: u16,
}

struct ImportDestination<'a> {
    view: ClusterViewId,
    repository: &'a str,
    placement: RepositoryPlacement,
}

impl RegistryCluster {
    /// Validates the caller's archive and publishes its verified contents through the image owner.
    pub(in crate::server) async fn import_image(
        &self,
        destination: &str,
        source: image_import_source::Client,
    ) -> Result<ImportedImage> {
        let (repository, tag) = parse_destination(destination)?;
        self.import_verified_image(repository, Some(tag), receive_layout(source))
            .await
    }

    /// Copies an OCI reference into the cluster using the daemon's upstream registry credentials.
    pub(in crate::server) async fn import_upstream_image(
        &self,
        destination: &str,
        source: &str,
        images: &crate::images::ImageService,
    ) -> Result<ImportedImage> {
        let session = images.open_upstream_import_session(source).await?;
        self.import_upstream_session(destination, session).await
    }

    /// Copies an image from an open OCI session and publishes it under the
    /// requested repository and tag.
    pub(crate) async fn import_upstream_session(
        &self,
        destination: &str,
        session: crate::images::RegistrySession,
    ) -> Result<ImportedImage> {
        let (repository, tag) = parse_destination(destination)?;
        self.import_verified_image(repository, Some(tag), upstream::download_image(session))
            .await
    }

    /// Copies an offline archive into `mantissa/guest` by digest. The installer
    /// can fetch and verify those files before selecting the guest.
    pub(super) async fn import_guest_archive(
        &self,
        source: image_import_source::Client,
    ) -> Result<ImportedImage> {
        self.import_verified_image(
            crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY,
            None,
            receive_layout(source),
        )
        .await
    }

    /// Copies guest files from a registry into `mantissa/guest` for the
    /// installer to verify by digest.
    pub(super) async fn import_guest_from_registry(
        &self,
        session: crate::images::RegistrySession,
    ) -> Result<ImportedImage> {
        self.import_verified_image(
            crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY,
            None,
            upstream::download_image(session),
        )
        .await
    }

    /// Sends the verified files to the repository owner for replication.
    /// Publishes the tag after its image and attachments are saved.
    async fn import_verified_image(
        &self,
        repository: &str,
        tag: Option<&str>,
        layout: impl Future<Output = Result<ImageLayout>>,
    ) -> Result<ImportedImage> {
        let view = self.state.view.active_view();
        self.require_registry_ready(view)?;
        let _import = self
            .state
            .image_import
            .try_acquire()
            .context("an image import is already running on this node")?;

        let layout = layout.await?;
        let primary = layout
            .manifests
            .iter()
            .find(|manifest| manifest.digest == layout.primary)
            .context("OCI archive has no primary manifest")?;
        let placement = {
            // Allocation is a registry write and must stop while a split or merge is preparing.
            let _mutation = self.registry_mutation(view)?;
            match self.find_placement(view, repository).await? {
                Lookup::Found(placement) => placement,
                Lookup::Uncertain => anyhow::bail!("registry placement could not be confirmed"),
                Lookup::Absent => {
                    let blob_bytes = layout.blobs.values().sum::<u64>();
                    let manifest_bytes = layout
                        .manifests
                        .iter()
                        .map(|manifest| manifest.size)
                        .sum::<u64>();
                    self.allocate(view, repository, blob_bytes + manifest_bytes)
                        .await?
                }
            }
        };
        let target = ImportDestination {
            view,
            repository,
            placement,
        };
        for (&digest, &size) in &layout.blobs {
            let path = blob_destination(repository, digest);
            let request = import_request(Method::POST, &path, &layout, digest, size).await?;
            self.publish_import_part(&target, digest, request).await?;
        }
        let mut copies = 0;
        for manifest in &layout.manifests {
            let confirmed = self
                .publish_import_manifest(&target, &layout, manifest, &manifest.digest.to_string())
                .await?;
            if manifest.digest == layout.primary {
                copies = confirmed;
            }
        }

        // Publish the tag last so clients can discover a release only after its artifacts are saved.
        let reference = if let Some(tag) = tag {
            copies = self
                .publish_import_manifest(&target, &layout, primary, tag)
                .await?;
            format!("cluster://{repository}:{tag}")
        } else {
            format!("cluster://{repository}@{}", layout.primary)
        };
        Ok(ImportedImage {
            reference,
            digest: layout.primary,
            copies,
        })
    }

    /// Reuses the original media type and file bytes for digest publication and the final tag.
    async fn publish_import_manifest(
        &self,
        target: &ImportDestination<'_>,
        layout: &ImageLayout,
        manifest: &ImportedManifest,
        reference: &str,
    ) -> Result<u16> {
        let path = format!("/v2/{}/manifests/{reference}", target.repository);
        let mut request =
            import_request(Method::PUT, &path, layout, manifest.digest, manifest.size).await?;
        request
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_str(&manifest.media_type)?);

        self.publish_import_part(target, manifest.digest, request)
            .await
    }

    /// Waits for the normal holder acknowledgement and checks the digest returned by the owner.
    async fn publish_import_part(
        &self,
        target: &ImportDestination<'_>,
        digest: Digest,
        request: Request,
    ) -> Result<u16> {
        let operation = PeerOperation::Import {
            placement: target.placement.clone(),
        };
        let response = self
            .route(target.placement.owner, target.view, operation, request)
            .await?;
        let status = response.status();
        if status != StatusCode::CREATED {
            let body = to_bytes(response.into_body(), 4096)
                .await
                .unwrap_or_default();
            anyhow::bail!(
                "registry could not save {digest} ({status}): {}",
                String::from_utf8_lossy(&body)
            );
        }
        let headers = response.headers();
        let saved: Digest = headers
            .get("docker-content-digest")
            .context("image owner did not confirm the digest")?
            .to_str()?
            .parse()?;
        ensure!(
            saved == digest,
            "image owner returned a different digest for {digest}"
        );
        let copies = headers
            .get(DURABLE_COPIES)
            .context("image owner did not confirm durable copies")?
            .to_str()?
            .parse()?;

        Ok(copies)
    }
}

/// Requires a valid repository and tag before an image import reads the source.
fn parse_destination(destination: &str) -> Result<(&str, &str)> {
    let (repository, tag) = destination
        .rsplit_once(':')
        .context("image import destination must be repository:version")?;
    validate_repository(repository)?;
    ManifestReference::Tag(tag).validate()?;

    Ok((repository, tag))
}

/// Connects bounded RPC chunks to the blocking tar reader without storing a second archive copy.
async fn receive_layout(source: image_import_source::Client) -> Result<ImageLayout> {
    let limit = IMAGE_IMPORT_CHUNK_BYTES as usize;
    let (mut output, input) = tokio::io::duplex(limit);
    let input = SyncIoBridge::new(input);
    let unpack = tokio::task::spawn_blocking(move || ImageLayout::unpack(input));
    let receive = async move {
        let mut total = 0u64;
        loop {
            let response = source.read_request().send().promise.await?;
            let bytes = response.get()?.get_data()?;
            if bytes.is_empty() {
                return Ok::<_, anyhow::Error>(());
            }
            ensure!(
                bytes.len() <= limit,
                "image import chunk exceeds its byte limit"
            );
            total += bytes.len() as u64;
            ensure!(
                total <= MAX_ARCHIVE_BYTES,
                "OCI archive exceeds its byte limit"
            );
            output.write_all(bytes).await?;
        }
    };
    // Check the unpack result first so a rejected archive reports the validation error.
    let (layout, transfer) = tokio::join!(unpack, receive);
    let layout = layout??;
    transfer?;

    Ok(layout)
}

/// Streams a verified staging file through the same OCI upload path used by external clients.
async fn import_request(
    method: Method,
    path: &str,
    layout: &ImageLayout,
    digest: Digest,
    size: u64,
) -> Result<Request> {
    let file = tokio::fs::File::open(layout.path(digest)).await?;
    let body = Body::from_stream(ReaderStream::new(file));
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .header(CONTENT_LENGTH, size)
        .body(body)?)
}
