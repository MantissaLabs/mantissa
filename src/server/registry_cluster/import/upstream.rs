use std::collections::{BTreeMap, VecDeque};

use anyhow::{Context, Result, ensure};
use mantissa_protocol::registry_capnp::ImageImportStage;
use mantissa_registry::{Descriptor, Digest, ManifestMetadata};
use tempfile::TempDir;

use super::layout::{ImageLayout, MAX_ARCHIVE_ENTRIES, blob_path};
use super::{ImportProgress, MAX_ARCHIVE_BYTES};
use crate::images::RegistrySession;

struct UpstreamImage {
    directory: TempDir,
    saved: BTreeMap<Digest, u64>,
    manifests: BTreeMap<Digest, Descriptor>,
    blobs: BTreeMap<Digest, Descriptor>,
    pending: VecDeque<Digest>,
    attachments: Vec<Descriptor>,
    bytes: u64,
}

/// Downloads the complete image, including all architectures and
/// attachments, so the registry can publish the original bytes.
pub(super) async fn download_image(
    session: RegistrySession,
    progress: &ImportProgress,
) -> Result<ImageLayout> {
    let (primary, raw) = session.read_upstream_manifest(&session.reference).await?;
    let primary_digest: Digest = primary.digest.parse()?;
    let mut image = UpstreamImage {
        directory: tempfile::tempdir()?,
        saved: BTreeMap::new(),
        manifests: BTreeMap::from([(primary_digest, primary.clone())]),
        blobs: BTreeMap::new(),
        pending: VecDeque::new(),
        attachments: Vec::new(),
        bytes: 0,
    };
    image
        .save_manifest_and_find_dependencies(&session, &primary, &raw)
        .await?;

    while let Some(digest) = image.pending.pop_front() {
        let descriptor = image
            .manifests
            .get(&digest)
            .context("missing upstream manifest descriptor")?
            .clone();
        let reference = session
            .reference
            .clone_with_digest(descriptor.digest.clone());
        let (downloaded, raw) = session.read_upstream_manifest(&reference).await?;
        ensure!(
            downloaded.size == descriptor.size,
            "upstream manifest size does not match {digest}"
        );
        image
            .save_manifest_and_find_dependencies(&session, &descriptor, &raw)
            .await?;
    }
    image.download_blobs(&session, progress).await?;

    ImageLayout::from_verified_image_files(
        image.directory,
        &primary,
        image.attachments,
        image.saved,
    )
}

impl UpstreamImage {
    /// Saves the original manifest and finds the files needed to import it.
    /// Follows platform manifests and attachments such as signatures.
    async fn save_manifest_and_find_dependencies(
        &mut self,
        session: &RegistrySession,
        descriptor: &Descriptor,
        raw: &[u8],
    ) -> Result<()> {
        let digest = descriptor.digest.parse()?;
        let metadata = ManifestMetadata::parse(&descriptor.media_type, raw)?;
        self.reserve_bytes(digest, descriptor.size)?;
        tokio::fs::write(blob_path(self.directory.path(), digest), raw).await?;

        for blob in metadata.config.into_iter().chain(metadata.layers) {
            let digest = blob.digest.parse()?;
            let previous = self.blobs.insert(digest, blob.clone());
            if let Some(previous) = previous {
                ensure!(
                    previous.size == blob.size,
                    "upstream blob sizes disagree for {digest}"
                );
            }
        }
        for child in metadata.manifests.into_iter().chain(metadata.subject) {
            self.queue_manifest(child)?;
        }

        let reference = session
            .reference
            .clone_with_digest(descriptor.digest.clone());
        let referrers = session.client.pull_referrers(&reference, None).await?;
        for entry in referrers.manifests {
            let attached = Descriptor {
                media_type: entry.media_type,
                digest: entry.digest,
                size: entry
                    .size
                    .try_into()
                    .context("invalid upstream referrer size")?,
            };
            if self.queue_manifest(attached.clone())? {
                self.attachments.push(attached);
            }
        }
        ensure!(
            self.blobs.len() + self.manifests.len() <= MAX_ARCHIVE_ENTRIES,
            "upstream image has too many blobs or manifests"
        );

        Ok(())
    }

    /// Queues each manifest once when several manifests refer to the same digest.
    fn queue_manifest(&mut self, descriptor: Descriptor) -> Result<bool> {
        let digest = descriptor.digest.parse()?;
        if let Some(known) = self.manifests.get(&digest) {
            ensure!(
                known == &descriptor,
                "upstream manifests disagree about {digest}"
            );
            return Ok(false);
        }
        self.manifests.insert(digest, descriptor);
        self.pending.push_back(digest);

        Ok(true)
    }

    /// Downloads the layers and configs listed by the verified manifests.
    /// Reuses bytes already saved under the same digest.
    async fn download_blobs(
        &mut self,
        session: &RegistrySession,
        progress: &ImportProgress,
    ) -> Result<()> {
        let blobs = std::mem::take(&mut self.blobs);
        let total = blobs
            .iter()
            .filter(|(digest, _)| !self.saved.contains_key(digest))
            .try_fold(self.bytes, |bytes, (_, file)| bytes.checked_add(file.size))
            .unwrap_or(0);
        let stage = ImageImportStage::FetchingUpstream;
        progress.report(stage, self.bytes, total).await;

        for (digest, descriptor) in blobs {
            if let Some(size) = self.saved.get(&digest) {
                ensure!(
                    *size == descriptor.size,
                    "upstream blob size does not match {digest}"
                );
                continue;
            }
            let previously_received = self.bytes;
            self.reserve_bytes(digest, descriptor.size)?;
            session
                .download_upstream_blob(
                    descriptor,
                    &blob_path(self.directory.path(), digest),
                    async |received| {
                        progress
                            .transfer(stage, previously_received + received, total)
                            .await;
                    },
                )
                .await?;
        }

        progress.report(stage, self.bytes, total).await;

        Ok(())
    }

    /// Charges each saved file to the shared byte limit for an image import.
    fn reserve_bytes(&mut self, digest: Digest, size: u64) -> Result<()> {
        self.bytes = self
            .bytes
            .checked_add(size)
            .filter(|total| *total <= MAX_ARCHIVE_BYTES)
            .context("upstream image exceeds the import byte limit")?;
        self.saved.insert(digest, size);

        Ok(())
    }
}
