use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::images::preparation::{
    ImageConfiguration, Inspection, Layer, PREPARATION_FORMAT, Prepared, Request,
};
use crate::images::registry::{
    ImageContent, ImageManifest, Manifest, RegistrySession, canonical_layer_type,
};
use crate::images::{ImageError, ImageResult};
use crate::runtime::records::PreparedImage;

use super::{
    DiskCache, Entry, MIB, Metadata, PreparationPhase, Staging, cache_io, file_digest,
    sync_directory, write_json,
};

impl DiskCache {
    /// Reserves source, extraction, and disk space before invoking either preparation stage.
    pub(super) async fn build(
        self: &Arc<Self>,
        key: &str,
        manifest: &str,
        architecture: &str,
        session: &RegistrySession,
        cancellation: &CancellationToken,
        progress: &watch::Sender<PreparationPhase>,
    ) -> ImageResult<PreparedImage> {
        let _worker = tokio::select! {
            _ = cancellation.cancelled() => return Err(ImageError::Cancelled),
            permit = self.workers.permits.clone().acquire_owned() => permit.map_err(|_| ImageError::Cancelled)?,
        };

        let reference = session.reference.clone_with_digest(manifest.into());
        let image = tokio::select! {
            _ = cancellation.cancelled() => return Err(ImageError::Cancelled),
            result = async {
                let (source, digest, _) = session.manifest(&reference, None).await?;
                session.image_manifest(digest, source, Some(architecture)).await
            } => result?,
        };

        let compressed = image
            .manifest
            .layers
            .iter()
            .try_fold(16 * MIB, |total, layer| total.checked_add(layer.size))
            .ok_or_else(|| ImageError::Limit("image staging bytes".into()))?;

        if matches!(image.content, ImageContent::Container(_)) {
            for layer in &image.manifest.layers {
                canonical_layer_type(&layer.media_type)?;
            }
        }

        // Snapshots declare the exact expanded size. Reject an oversized
        // restore before downloading the layer or creating any staging files.
        let mut reservations = vec![self.reserve(compressed).await?];
        if let ImageContent::Snapshot(config) = &image.content {
            reservations.push(self.reserve(config.disk_bytes).await?);
        }

        let path = self.root.join("staging").join(Uuid::new_v4().to_string());
        tokio::fs::create_dir(&path).await.map_err(cache_io)?;
        let mut staging = Staging {
            path,
            reservations,
            _evicted_image: None,
        };

        let result = self
            .build_staged(key, image, session, cancellation, progress, &mut staging)
            .await;

        if tokio::fs::remove_dir_all(&staging.path).await.is_err() {
            self.pending_cleanup.lock().push(staging);
        }

        result
    }

    /// Publishes only a fully verified disk, preserving the original manifest as execution identity.
    async fn build_staged(
        self: &Arc<Self>,
        key: &str,
        image: ImageManifest,
        session: &RegistrySession,
        cancellation: &CancellationToken,
        progress: &watch::Sender<PreparationPhase>,
        staging: &mut Staging,
    ) -> ImageResult<PreparedImage> {
        let input = staging.path.join("input");
        let output = staging.path.join("output");
        tokio::fs::create_dir_all(input.join("blobs/sha256"))
            .await
            .map_err(cache_io)?;
        tokio::fs::create_dir(&output).await.map_err(cache_io)?;

        progress.send_replace(PreparationPhase::Downloading);

        for descriptor in &image.manifest.layers {
            let path = input.join("blobs/sha256").join(
                descriptor
                    .digest
                    .strip_prefix("sha256:")
                    .ok_or_else(|| ImageError::Verification("layer digest".into()))?,
            );
            if !path.exists() {
                tokio::select! {
                    _ = cancellation.cancelled() => return Err(ImageError::Cancelled),
                    result = session.download(descriptor, &path) => result?,
                }
            }
        }

        let path = output.join("application.ext4");
        let (prepared, disk_digest) = match image.content {
            ImageContent::Container(bytes) => {
                self.prepare_container(&image.manifest, &bytes, staging, cancellation, progress)
                    .await?
            }
            ImageContent::Snapshot(config) => {
                progress.send_replace(PreparationPhase::Preparing);

                let layer = input
                    .join("blobs/sha256")
                    .join(config.layer.digest.trim_start_matches("sha256:"));
                let disk = path.clone();
                let cancellation = cancellation.clone();

                // Wait for the writer even after cancellation. Staging owns the
                // reservation until the worker has closed the unfinished disk.
                tokio::task::spawn_blocking(move || config.restore(&layer, &disk, &cancellation))
                    .await
                    .map_err(|_| ImageError::Preparation("snapshot restore task failed".into()))??
            }
        };

        let disk_bytes = prepared.disk_bytes;
        let metadata = Metadata {
            key: key.into(),
            manifest: image.digest.clone(),
            architecture: image.architecture.clone(),
            format: PREPARATION_FORMAT,
            disk_bytes,
            disk_digest,
            filesystem_uuid: prepared.filesystem_uuid.clone(),
            process: prepared.process.clone(),
        };

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            tokio::fs::File::open(&path)
                .await
                .map_err(cache_io)?
                .set_permissions(std::fs::Permissions::from_mode(0o444))
                .await
                .map_err(cache_io)?;
        }

        write_json(&output.join("metadata.json"), &metadata).await?;
        sync_directory(&output).await?;

        if cancellation.is_cancelled() {
            return Err(ImageError::Cancelled);
        }

        let published = self.root.join("entries").join(key);
        tokio::fs::rename(&output, &published)
            .await
            .map_err(cache_io)?;
        if let Err(error) = sync_directory(&self.root.join("entries")).await {
            let reservation = staging.reservations.pop().ok_or_else(|| {
                ImageError::Preparation("missing published disk reservation".into())
            })?;
            self.pending_cleanup.lock().push(Staging {
                path: published,
                reservations: vec![reservation],
                _evicted_image: None,
            });
            return Err(error);
        }

        let reservation = staging
            .reservations
            .pop()
            .ok_or_else(|| ImageError::Preparation("missing disk reservation".into()))?;
        let mut result = PreparedImage::new(
            image.digest,
            image.architecture,
            published.join("application.ext4"),
            disk_bytes,
            key.into(),
            reservation,
        );
        result.process = prepared.process.into();
        result.filesystem_uuid = prepared.filesystem_uuid;

        self.entries.lock().insert(
            key.into(),
            Entry {
                image: result.clone(),
                used: Instant::now(),
                verification: None,
            },
        );

        Ok(result)
    }

    /// Inspect container layers before reserving space for extraction and
    /// ext4 construction. Snapshots already declare their exact disk size.
    async fn prepare_container(
        self: &Arc<Self>,
        manifest: &Manifest,
        bytes: &[u8],
        staging: &mut Staging,
        cancellation: &CancellationToken,
        progress: &watch::Sender<PreparationPhase>,
    ) -> ImageResult<(Prepared, String)> {
        let input = staging.path.join("input");
        let output = staging.path.join("output");
        let mut request = self.layout(&input, manifest, bytes).await?;
        write_json(&input.join("request.json"), &request).await?;

        progress.send_replace(PreparationPhase::Verifying);
        let inspection: Inspection = self
            .workers
            .run("inspect", &input, &output, None, cancellation)
            .await?;

        let extraction = inspection
            .file_bytes
            .checked_add(inspection.archive_bytes)
            .and_then(|bytes| bytes.checked_add(inspection.inodes.checked_mul(64 * 1024)?))
            .ok_or_else(|| ImageError::Limit("extracted image allocation".into()))?;
        let disk_bytes = inspection
            .file_bytes
            .checked_add(
                inspection
                    .inodes
                    .checked_mul(4096)
                    .ok_or_else(|| ImageError::Limit("image filesystem metadata".into()))?,
            )
            .and_then(|bytes| bytes.checked_add(self.configuration.disk_headroom_bytes))
            .and_then(|bytes| bytes.div_ceil(MIB).checked_mul(MIB))
            .filter(|bytes| *bytes <= self.configuration.max_disk_bytes)
            .ok_or_else(|| ImageError::Limit("application disk capacity".into()))?;

        staging.reservations.push(self.reserve(extraction).await?);
        staging.reservations.push(self.reserve(disk_bytes).await?);

        request.disk_bytes = disk_bytes;
        request.disk_inodes = inspection
            .inodes
            .checked_add(inspection.inodes / 4)
            .and_then(|inodes| inodes.checked_add(1024))
            .ok_or_else(|| ImageError::Limit("application disk inodes".into()))?;
        write_json(&input.join("request.json"), &request).await?;

        progress.send_replace(PreparationPhase::Preparing);
        let prepared: Prepared = self
            .workers
            .run("prepare", &input, &output, None, cancellation)
            .await?;

        if prepared.disk_bytes != disk_bytes || prepared.filesystem_uuid != request.filesystem_uuid
        {
            return Err(ImageError::Verification("prepared disk geometry".into()));
        }

        let path = output.join("application.ext4");
        let disk_digest = tokio::select! {
            _ = cancellation.cancelled() => return Err(ImageError::Cancelled),
            result = file_digest(&path, disk_bytes) => result?,
        };

        tokio::fs::remove_dir_all(output.join("bundle"))
            .await
            .map_err(cache_io)?;
        tokio::fs::remove_file(output.join("result.json"))
            .await
            .map_err(cache_io)?;

        Ok((prepared, disk_digest))
    }

    /// Creates a local OCI layout for umoci while retaining the verified source digest separately.
    async fn layout(&self, path: &Path, source: &Manifest, bytes: &[u8]) -> ImageResult<Request> {
        #[derive(Deserialize)]
        struct Configuration {
            rootfs: Rootfs,
            config: Option<ImageConfiguration>,
        }
        #[derive(Deserialize)]
        struct Rootfs {
            diff_ids: Vec<String>,
        }
        let config: Configuration = serde_json::from_slice(bytes)
            .map_err(|_| ImageError::Verification("image rootfs configuration".into()))?;
        config
            .config
            .unwrap_or_default()
            .validate_microvm()
            .map_err(|_| ImageError::Unsupported("image process configuration".into()))?;
        if config.rootfs.diff_ids.len() != source.layers.len() {
            return Err(ImageError::Verification("image layer diff-id count".into()));
        }

        let descriptor = source
            .config
            .as_ref()
            .ok_or_else(|| ImageError::Verification("missing image configuration".into()))?;
        tokio::fs::write(
            path.join("blobs/sha256")
                .join(descriptor.digest.trim_start_matches("sha256:")),
            bytes,
        )
        .await
        .map_err(cache_io)?;
        tokio::fs::write(path.join("config.json"), bytes)
            .await
            .map_err(cache_io)?;

        let layers = source
            .layers
            .iter()
            .map(|layer| {
                Ok(serde_json::json!({
                    "mediaType": canonical_layer_type(&layer.media_type)?,
                    "digest": layer.digest,
                    "size": layer.size,
                }))
            })
            .collect::<ImageResult<Vec<_>>>()?;

        let manifest = serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": descriptor.digest,
                "size": descriptor.size,
            },
            "layers": layers,
        });

        let bytes = serde_json::to_vec(&manifest)
            .map_err(|_| ImageError::Preparation("encode OCI layout".into()))?;
        let digest = format!("sha256:{:x}", Sha256::digest(&bytes));
        tokio::fs::write(
            path.join("blobs/sha256")
                .join(digest.trim_start_matches("sha256:")),
            &bytes,
        )
        .await
        .map_err(cache_io)?;
        write_json(
            &path.join("oci-layout"),
            &serde_json::json!({"imageLayoutVersion": "1.0.0"}),
        )
        .await?;
        write_json(
            &path.join("index.json"),
            &serde_json::json!({
                "schemaVersion": 2,
                "manifests": [{
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "digest": digest,
                    "size": bytes.len(),
                    "annotations": {
                        "org.opencontainers.image.ref.name": "application",
                    },
                }],
            }),
        )
        .await?;

        let layers = source
            .layers
            .iter()
            .zip(config.rootfs.diff_ids)
            .map(|(layer, diff_id)| Layer {
                digest: layer.digest.clone(),
                diff_id,
                gzip: layer.media_type.ends_with("gzip"),
            })
            .collect();

        Ok(Request {
            layers,
            max_expanded_bytes: self.configuration.max_expanded_bytes,
            max_inodes: self.configuration.max_inodes,
            disk_bytes: 0,
            disk_inodes: 0,
            filesystem_uuid: Uuid::new_v4().to_string(),
            umoci: "/tools/umoci".into(),
            mke2fs: "/tools/mke2fs".into(),
        })
    }
}
