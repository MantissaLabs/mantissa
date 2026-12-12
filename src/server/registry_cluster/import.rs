mod layout;
mod snapshot;
pub(super) mod upstream;

use anyhow::{Context, Result, ensure};
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, StatusCode};
use mantissa_protocol::registry_capnp::{
    IMAGE_IMPORT_CHUNK_BYTES, ImageImportStage, image_import_progress, image_import_source,
};
use mantissa_registry::{Digest, ManifestReference, validate_repository};
use std::cell::Cell;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio_util::io::{ReaderStream, SyncIoBridge};

use self::layout::{ImageLayout, ImportedManifest};
use super::placement::Lookup;
use super::publication::blob_destination;
use super::transport::PeerOperation;
use super::{RegistryCluster, is_snapshot_repository};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::RepositoryPlacement;

pub(super) const DURABLE_COPIES: &str = "mantissa-registry-copies";
const MAX_ARCHIVE_BYTES: u64 = 32 * 1024 * 1024 * 1024 + 16 * 1024 * 1024;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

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

/// Reports import stages without making publication depend on the caller reading progress.
#[derive(Default)]
pub(crate) struct ImportProgress {
    client: Option<image_import_progress::Client>,
    last_update: Cell<Option<Instant>>,
    disconnected: Cell<bool>,
}

impl ImportProgress {
    /// Gives CLI imports a progress receiver while guest installs can run without one.
    fn new(client: Option<image_import_progress::Client>) -> Self {
        Self {
            client,
            ..Self::default()
        }
    }

    /// Sends stage changes and the final byte count even when a periodic update just ran.
    async fn report(&self, stage: ImageImportStage, bytes: u64, total: u64) {
        if self.disconnected.get() {
            return;
        }
        let Some(client) = &self.client else {
            return;
        };

        self.last_update.set(Some(Instant::now()));
        let mut request = client.update_request();
        let mut update = request.get();
        update.set_stage(stage);
        update.set_bytes(bytes);
        update.set_total_bytes(total);

        let response = tokio::time::timeout(PROGRESS_INTERVAL, request.send().promise).await;
        self.disconnected.set(!matches!(response, Ok(Ok(_))));
    }

    /// Limits periodic byte updates so archive chunks and small layers do not flood the CLI.
    async fn transfer(&self, stage: ImageImportStage, bytes: u64, total: u64) {
        if self.client.is_none() {
            return;
        }
        if self
            .last_update
            .get()
            .is_none_or(|last| last.elapsed() >= PROGRESS_INTERVAL)
        {
            self.report(stage, bytes, total).await;
        }
    }
}

impl RegistryCluster {
    /// Validates the caller's archive and publishes its verified contents through the image owner.
    pub(in crate::server) async fn import_image(
        &self,
        destination: &str,
        source: image_import_source::Client,
        archive_bytes: u64,
        progress: Option<image_import_progress::Client>,
    ) -> Result<ImportedImage> {
        let (repository, tag) = parse_destination(destination)?;
        let progress = ImportProgress::new(progress);
        self.import_verified_image(
            repository,
            Some(tag),
            receive_layout(source, archive_bytes, &progress),
            &progress,
        )
        .await
    }

    /// Copies an OCI reference into the cluster using the daemon's upstream registry credentials.
    pub(in crate::server) async fn import_upstream_image(
        &self,
        destination: &str,
        source: &str,
        images: &crate::images::ImageService,
        progress: Option<image_import_progress::Client>,
    ) -> Result<ImportedImage> {
        let progress = ImportProgress::new(progress);
        progress
            .report(ImageImportStage::FetchingUpstream, 0, 0)
            .await;
        let session = images.open_upstream_import_session(source).await?;
        self.import_upstream_session(destination, session, &progress)
            .await
    }

    /// Copies an image from an open OCI session and publishes it under the
    /// requested repository and tag.
    pub(crate) async fn import_upstream_session(
        &self,
        destination: &str,
        session: crate::images::RegistrySession,
        progress: &ImportProgress,
    ) -> Result<ImportedImage> {
        let (repository, tag) = parse_destination(destination)?;
        self.import_verified_image(
            repository,
            Some(tag),
            upstream::download_image(session, progress),
            progress,
        )
        .await
    }

    /// Copies an offline archive into `mantissa/guest` by digest. The installer
    /// can fetch and verify those files before selecting the guest.
    pub(super) async fn import_guest_archive(
        &self,
        source: image_import_source::Client,
    ) -> Result<ImportedImage> {
        let progress = ImportProgress::default();
        self.import_verified_image(
            crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY,
            None,
            receive_layout(source, 0, &progress),
            &progress,
        )
        .await
    }

    /// Copies guest files from a registry into `mantissa/guest` for the
    /// installer to verify by digest.
    pub(super) async fn import_guest_from_registry(
        &self,
        session: crate::images::RegistrySession,
    ) -> Result<ImportedImage> {
        let progress = ImportProgress::default();
        self.import_verified_image(
            crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY,
            None,
            upstream::download_image(session, &progress),
            &progress,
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
        progress: &ImportProgress,
    ) -> Result<ImportedImage> {
        ensure!(
            !is_snapshot_repository(repository),
            "use agents snapshot to publish a saved filesystem"
        );
        let view = self.state.view.active_view();
        let _import = self.begin_import(view)?;

        let layout = layout.await?;
        let primary = layout
            .manifests
            .iter()
            .find(|manifest| manifest.digest == layout.primary)
            .context("OCI archive has no primary manifest")?;
        let bytes = layout.blobs.values().sum::<u64>()
            + layout
                .manifests
                .iter()
                .map(|manifest| manifest.size)
                .sum::<u64>();
        let stage = ImageImportStage::SavingCopies;
        progress.report(stage, 0, bytes).await;

        let target = self.import_destination(view, repository, bytes).await?;
        let mut saved = 0;
        for (&digest, &size) in &layout.blobs {
            let path = blob_destination(repository, digest);
            let request = import_request(Method::POST, &path, &layout, digest, size).await?;
            self.publish_import_part(&target, digest, request).await?;
            saved += size;
            progress.transfer(stage, saved, bytes).await;
        }
        let mut copies = 0;
        for manifest in &layout.manifests {
            let confirmed = self
                .publish_import_manifest(&target, &layout, manifest, &manifest.digest.to_string())
                .await?;
            if manifest.digest == layout.primary {
                copies = confirmed;
            }
            saved += manifest.size;
            progress.transfer(stage, saved, bytes).await;
        }

        // Publish the tag last so clients can discover a release only after its artifacts are saved.
        let reference = if let Some(tag) = tag {
            progress.report(stage, saved, bytes).await;
            progress.report(ImageImportStage::PublishingTag, 0, 0).await;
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

    /// Bound staging across all imports, including snapshots of local disks.
    fn begin_import(&self, view: ClusterViewId) -> Result<tokio::sync::SemaphorePermit<'_>> {
        self.require_registry_ready(view)?;
        self.state
            .image_import
            .try_acquire()
            .context("an image import is already running on this node")
    }

    /// Recheck placement after staging. A split or merge may have started
    /// while the caller was building the image.
    async fn import_destination<'a>(
        &self,
        view: ClusterViewId,
        repository: &'a str,
        bytes: u64,
    ) -> Result<ImportDestination<'a>> {
        self.require_view(view)?;
        let placement = {
            // Allocation is a registry write and must stop while a split or merge is preparing.
            let _mutation = self.registry_mutation(view)?;
            match self.find_placement(view, repository).await? {
                Lookup::Found(placement) => placement,
                Lookup::Uncertain => anyhow::bail!("registry placement could not be confirmed"),
                Lookup::Absent => self.allocate(view, repository, bytes).await?,
            }
        };

        Ok(ImportDestination {
            view,
            repository,
            placement,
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
        let (saved, copies) = import_confirmation(response).await?;
        ensure!(
            saved == digest,
            "image owner returned a different digest for {digest}"
        );

        Ok(copies)
    }
}

/// Verify the registry acknowledgement for both a new import and a retried tag.
async fn import_confirmation(response: axum::response::Response) -> Result<(Digest, u16)> {
    let status = response.status();
    if status != StatusCode::CREATED {
        let body = to_bytes(response.into_body(), 4096)
            .await
            .unwrap_or_default();
        anyhow::bail!(
            "registry could not save content ({status}): {}",
            String::from_utf8_lossy(&body)
        );
    }

    let headers = response.headers();
    let saved: Digest = headers
        .get("docker-content-digest")
        .context("image owner did not confirm the digest")?
        .to_str()?
        .parse()?;
    let copies = headers
        .get(DURABLE_COPIES)
        .context("image owner did not confirm durable copies")?
        .to_str()?
        .parse()?;

    ensure!(copies > 0, "registry confirmed no durable copies");

    Ok((saved, copies))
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
async fn receive_layout(
    source: image_import_source::Client,
    archive_bytes: u64,
    progress: &ImportProgress,
) -> Result<ImageLayout> {
    let stage = ImageImportStage::ReceivingArchive;
    progress.report(stage, 0, archive_bytes).await;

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
                progress.report(stage, total, archive_bytes).await;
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
            progress.transfer(stage, total, archive_bytes).await;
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
