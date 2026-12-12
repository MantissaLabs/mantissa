//! Publish and restore a verified filesystem. The registry only sees encrypted
//! bytes, including when a holder copies a snapshot during cluster repair.

use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::sync::Arc;

use anyhow::{Result, ensure};
use chacha20poly1305::{ChaCha20Poly1305, aead::stream::EncryptorBE32};
use mantissa_registry::{Descriptor, Digest, ManifestMetadata};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::saved::VerifiedDisk;
use super::{DiskCache, PREPARATION_FORMAT, open_disk};
use crate::images::{ImageOwner, ImageProcess};
use crate::runtime::resources::RuntimeStorageReservation;
use crate::secrets::crypto::SecretKeyring;

const ARTIFACT: &str = "application/vnd.mantissa.snapshot.v1";
const CONFIG: &str = "application/vnd.mantissa.snapshot.config.v1+json";
const LAYER: &str = "application/vnd.mantissa.snapshot.ext4.v1+zstd+encrypted";
const SOURCE: &str = "io.mantissa.snapshot.source";
const CHUNK_BYTES: usize = 1024 * 1024;
const TAG_BYTES: u64 = 16;

mod restore;

#[cfg(test)]
mod tests;

/// The registry compares this digest on retry without reading the private
/// configuration or the controller's records.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct SnapshotSource(pub(super) Digest);

impl SnapshotSource {
    /// Bind the encrypted configuration to the source recorded on the manifest.
    /// A holder cannot move it to a different launch by editing the annotation.
    pub(crate) fn config_context(&self) -> Vec<u8> {
        format!("{CONFIG}/{}", self.0).into_bytes()
    }

    /// A tag can confirm a retry only for a snapshot of the same launch.
    /// The registry reserves the source annotation for trusted publishers.
    pub(crate) fn matches(&self, manifest: &ManifestMetadata) -> bool {
        manifest.artifact_type.as_deref() == Some(ARTIFACT)
            && manifest
                .config
                .as_ref()
                .is_some_and(|config| config.media_type == CONFIG)
            && matches!(manifest.layers.as_slice(), [layer] if layer.media_type == LAYER)
            && manifest.annotations.get(SOURCE) == Some(&self.0.to_string())
    }
}

/// Keep the verified disk and its source together until staging finishes.
pub(crate) struct PinnedSnapshot {
    pub(super) cache: Arc<DiskCache>,
    pub(super) source: SnapshotSource,
    pub(super) disk: VerifiedDisk,
}

/// Keep the staging charge until the registry has consumed the encrypted layer.
pub(crate) struct StagedSnapshot {
    pub source: SnapshotSource,
    pub manifest: Vec<u8>,
    pub config: Vec<u8>,
    pub disk: File,
    pub layer: Descriptor,
    _reservation: RuntimeStorageReservation,
}

impl PinnedSnapshot {
    /// Reserve space before reading the disk. Move the permit and reservation
    /// into the worker so cancelling the RPC cannot free them during compression.
    pub(crate) async fn stage(self, keyring: SecretKeyring) -> Result<StagedSnapshot> {
        let limits = &self.cache.configuration;
        let size = self.disk.image.allocated_bytes;
        ensure!(
            size <= limits.max_disk_bytes.min(limits.max_expanded_bytes),
            "snapshot exceeds the disk size limit"
        );

        // Charge even an incompressible disk, including the final authentication tag.
        let compressed = zstd::zstd_safe::compress_bound(usize::try_from(size)?) as u64;
        let overhead = (compressed / CHUNK_BYTES as u64 + 1) * TAG_BYTES;
        let limit = compressed
            .saturating_add(overhead)
            .min(limits.max_layer_bytes)
            .min(limits.max_compressed_bytes);

        let permit = self.cache.workers.permits.clone().acquire_owned().await?;
        let reservation = self.cache.reserve(limit).await?;
        let file = open_disk(&self.disk.image.disk_path, size)
            .await?
            .into_std()
            .await;

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            self.build(file, limit, reservation, &keyring)
        })
        .await?
    }

    /// Build one OCI artifact from the disk and the image's process defaults.
    /// Per-run environment overrides, mounts and credentials never enter this config.
    fn build(
        self,
        file: File,
        limit: u64,
        reservation: RuntimeStorageReservation,
        keyring: &SecretKeyring,
    ) -> Result<StagedSnapshot> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(key.as_mut())?;

        let image = &self.disk.image;

        // An unnamed file is removed even if the daemon stops during upload.
        let mut disk = tempfile::tempfile_in(self.cache.root.join("staging"))?;
        let layer = write_layer(
            file,
            &mut disk,
            &key,
            image.allocated_bytes,
            &self.disk.digest,
            limit,
        )?;
        disk.rewind()?;

        let config = SnapshotConfig {
            owner: self.disk.owner,
            architecture: image.architecture.clone(),
            preparation_format: PREPARATION_FORMAT,
            image_digest: image.manifest_digest.parse()?,
            process: (*image.process).clone(),
            filesystem_uuid: Uuid::parse_str(&image.filesystem_uuid)?,
            disk_bytes: image.allocated_bytes,
            disk_digest: self.disk.digest,
            layer: layer.clone(),
            key,
        };
        let plaintext = Zeroizing::new(serde_json::to_vec(&config)?);
        let encrypted = keyring.encrypt_payload(self.source.config_context(), &plaintext)?;
        let config = serde_json::to_vec(&encrypted)?;
        let limits = &self.cache.configuration;
        ensure!(
            config.len() as u64 <= limits.max_config_bytes,
            "snapshot configuration exceeds its size limit"
        );

        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": crate::images::registry::OCI_MANIFEST,
            "artifactType": ARTIFACT,
            "annotations": {
                (SOURCE): self.source
            },
            "config": {
                "mediaType": CONFIG,
                "digest": Digest::of(&config),
                "size": config.len()
            },
            "layers": [&layer]
        }))?;
        ensure!(
            manifest.len() as u64 <= limits.max_manifest_bytes,
            "snapshot manifest exceeds its size limit"
        );

        Ok(StagedSnapshot {
            source: self.source,
            manifest,
            config,
            disk,
            layer,
            _reservation: reservation,
        })
    }
}

/// Only the image service opens this configuration. The disk key must
/// never reach the prepared image, workload record or guest.
#[derive(Serialize, Deserialize)]
pub(in crate::images) struct SnapshotConfig {
    owner: ImageOwner,
    pub(in crate::images) architecture: String,
    preparation_format: u32,
    image_digest: Digest,
    pub(in crate::images) process: ImageProcess,
    filesystem_uuid: Uuid,
    pub(super) disk_bytes: u64,
    disk_digest: String,
    pub(super) layer: Descriptor,
    key: Zeroizing<[u8; 32]>,
}

/// Hash exactly the bytes consumed by Zstandard so the verification and
/// compression passes cannot observe different contents.
struct DiskReader {
    file: File,
    hash: Sha256,
}

impl Read for DiskReader {
    /// Feed the raw digest before the encoder transforms each block.
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.file.read(buffer)?;
        self.hash.update(&buffer[..count]);
        Ok(count)
    }
}

/// Encrypt a single Zstandard stream in bounded records. Each export uses
/// a fresh key for this layer alone, so the stream counter can start at zero.
/// A short final record authenticates the end even for an exact chunk multiple.
fn write_layer(
    file: File,
    disk: &mut impl Write,
    key: &[u8; 32],
    bytes: u64,
    expected: &str,
    limit: u64,
) -> Result<Descriptor> {
    let reader = DiskReader {
        file,
        hash: Sha256::new(),
    };
    let mut compressed = zstd::stream::read::Encoder::new(reader.take(bytes + 1), 1)?;
    let mut stream = EncryptorBE32::<ChaCha20Poly1305>::new(key.into(), &Default::default());
    let mut buffer = Zeroizing::new(Vec::with_capacity(CHUNK_BYTES + TAG_BYTES as usize));
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut write_record = |record: &[u8]| -> Result<()> {
        size += record.len() as u64;
        ensure!(size <= limit, "snapshot exceeds the layer size limit");
        disk.write_all(record)?;
        hash.update(record);
        Ok(())
    };

    loop {
        buffer.clear();
        compressed
            .by_ref()
            .take(CHUNK_BYTES as u64)
            .read_to_end(&mut buffer)?;
        if buffer.len() < CHUNK_BYTES {
            break;
        }

        stream
            .encrypt_next_in_place(&[], &mut *buffer)
            .map_err(|_| anyhow::anyhow!("snapshot encryption failed"))?;
        write_record(&buffer)?;
    }

    let reader = compressed.finish().into_inner();
    ensure!(reader.limit() == 1, "saved disk size changed");
    let digest = reader.into_inner().hash.finalize();
    ensure!(
        format!("sha256:{digest:x}") == expected,
        "saved disk digest changed"
    );

    stream
        .encrypt_last_in_place(&[], &mut *buffer)
        .map_err(|_| anyhow::anyhow!("snapshot encryption failed"))?;
    write_record(&buffer)?;

    Ok(Descriptor {
        media_type: LAYER.into(),
        digest: format!("sha256:{:x}", hash.finalize()),
        size,
    })
}
