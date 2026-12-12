//! Reconstruct one verified ext4 base without mounting the saved filesystem.

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

use chacha20poly1305::{ChaCha20Poly1305, aead::stream::DecryptorBE32};
use sha2::{Digest as _, Sha256};
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

use super::{
    ARTIFACT, CHUNK_BYTES, CONFIG, LAYER, SOURCE, SnapshotConfig, SnapshotSource, TAG_BYTES,
};
use crate::images::cache::cache_io;
use crate::images::config::ImagesConfig;
use crate::images::preparation::{FILESYSTEM_BLOCK_BYTES, PREPARATION_FORMAT, Prepared};
use crate::images::registry::{Descriptor, Manifest, OCI_MANIFEST};
use crate::images::{ImageError, ImageResult};
use crate::secrets::crypto::SecretKeyring;
use crate::workload::execution::validate_digest;

impl SnapshotSource {
    /// Check the published format before downloading the encrypted configuration.
    /// The repository controls access, but cannot turn an ordinary image into a disk.
    pub(in crate::images) fn from_manifest(
        manifest: &Manifest,
    ) -> ImageResult<(Self, &Descriptor)> {
        let [layer] = manifest.layers.as_slice() else {
            return Err(ImageError::Unsupported(
                "a snapshot requires exactly one disk layer".into(),
            ));
        };

        if manifest.media_type.as_deref() != Some(OCI_MANIFEST)
            || manifest.artifact_type.as_deref() != Some(ARTIFACT)
        {
            return Err(ImageError::Unsupported("snapshot manifest format".into()));
        }

        let config = manifest
            .config
            .as_ref()
            .map(|config| config.media_type.as_str());
        if config != Some(CONFIG) || layer.media_type != LAYER {
            return Err(ImageError::Unsupported(
                "snapshot config or layer type".into(),
            ));
        }

        let digest = manifest
            .annotations
            .get(SOURCE)
            .and_then(|value| value.parse().ok())
            .ok_or_else(|| ImageError::Verification("snapshot source digest".into()))?;

        Ok((Self(digest), layer))
    }

    /// Authenticate the configuration against the manifest before using any
    /// disk sizes, process defaults or keys supplied by a registry holder.
    pub(in crate::images) fn open(
        self,
        keyring: &SecretKeyring,
        bytes: &[u8],
        layer: &Descriptor,
        limits: &ImagesConfig,
    ) -> ImageResult<SnapshotConfig> {
        let envelope = serde_json::from_slice(bytes)
            .map_err(|_| ImageError::Verification("snapshot envelope".into()))?;
        let plaintext = keyring
            .decrypt_payload(self.config_context(), &envelope)
            .map(Zeroizing::new)
            .map_err(|_| {
                ImageError::Verification("snapshot configuration authentication".into())
            })?;
        let config: SnapshotConfig = serde_json::from_slice(&plaintext)
            .map_err(|_| ImageError::Verification("snapshot configuration".into()))?;
        config.validate(layer, limits)?;

        Ok(config)
    }
}

impl SnapshotConfig {
    /// The encrypted descriptor identifies the only layer this key may open.
    /// Apply the receiving worker's limits even if the publisher allowed more.
    pub(super) fn validate(&self, layer: &Descriptor, limits: &ImagesConfig) -> ImageResult<()> {
        if self.layer.digest != layer.digest
            || self.layer.size != layer.size
            || self.layer.media_type != layer.media_type
        {
            return Err(ImageError::Verification("snapshot layer descriptor".into()));
        }

        if self.preparation_format != PREPARATION_FORMAT {
            return Err(ImageError::Unsupported(
                "snapshot preparation format".into(),
            ));
        }

        if !matches!(self.architecture.as_str(), "x86_64" | "aarch64") {
            return Err(ImageError::Unsupported("snapshot architecture".into()));
        }

        if self.filesystem_uuid.is_nil() || validate_digest(&self.disk_digest).is_err() {
            return Err(ImageError::Verification("snapshot disk identity".into()));
        }

        if self.disk_bytes == 0 || !self.disk_bytes.is_multiple_of(FILESYSTEM_BLOCK_BYTES) {
            return Err(ImageError::Verification("snapshot disk size".into()));
        }

        if self.disk_bytes > limits.max_disk_bytes.min(limits.max_expanded_bytes) {
            return Err(ImageError::Limit("snapshot disk bytes".into()));
        }

        let process = &self.process;
        if !Path::new(&process.working_directory).is_absolute()
            || !(1..=64).contains(&process.stop_signal)
            || process.environment(&[]).is_err()
        {
            return Err(ImageError::Verification("snapshot process defaults".into()));
        }

        if process.uid == u32::MAX
            || process.gid == u32::MAX
            || process.supplementary_gids.len() > 65_536
            || process.supplementary_gids.contains(&u32::MAX)
        {
            return Err(ImageError::Verification("snapshot user or groups".into()));
        }

        Ok(())
    }

    /// Write straight into the staging directory while the cache holds the
    /// disk reservation. Only the shared cache installer can publish the file.
    pub(in crate::images::cache) fn restore(
        self,
        layer: &Path,
        path: &Path,
        cancellation: &CancellationToken,
    ) -> ImageResult<(Prepared, String)> {
        let input = File::open(layer).map_err(cache_io)?;
        let mut disk = File::create_new(path).map_err(cache_io)?;
        restore_layer(
            input,
            &mut disk,
            &self.key,
            self.disk_bytes,
            &self.disk_digest,
            cancellation,
        )?;

        #[cfg(target_os = "linux")]
        {
            let identity =
                mantissa_guest::filesystem_uuid(path, mantissa_guest::model::Filesystem::Ext4)
                    .map_err(|_| ImageError::Verification("snapshot ext4 superblock".into()))?;
            if identity != Some(self.filesystem_uuid) {
                return Err(ImageError::Verification("snapshot filesystem UUID".into()));
            }
        }

        disk.sync_all().map_err(cache_io)?;
        let prepared = Prepared {
            process: self.process,
            disk_bytes: self.disk_bytes,
            filesystem_uuid: self.filesystem_uuid.to_string(),
        };

        Ok((prepared, self.disk_digest))
    }
}

/// Read through the authenticated end of the stream even when the expected
/// length has been reached. Reject excess bytes before writing past the reservation.
pub(super) fn restore_layer(
    input: impl Read,
    disk: &mut impl Write,
    key: &[u8; 32],
    bytes: u64,
    digest: &str,
    cancellation: &CancellationToken,
) -> ImageResult<()> {
    let records = Records {
        input,
        stream: Some(DecryptorBE32::new(key.into(), &Default::default())),
        buffer: Zeroizing::new(Vec::with_capacity(RECORD_BYTES)),
        offset: 0,
    };
    let mut decoder = zstd::stream::read::Decoder::new(records).map_err(cache_io)?;

    // The level 1 encoder fits within an 8 MiB window. A larger declared
    // disk must not let a frame allocate more decoder memory.
    const MAX_WINDOW_LOG: u32 = 23;
    decoder.window_log_max(MAX_WINDOW_LOG).map_err(cache_io)?;

    let mut hash = Sha256::new();
    let mut remaining = bytes;
    let mut buffer = Zeroizing::new(vec![0u8; CHUNK_BYTES]);
    loop {
        if cancellation.is_cancelled() {
            return Err(ImageError::Cancelled);
        }

        let count = decoder
            .read(&mut buffer)
            .map_err(|_| ImageError::Verification("encrypted snapshot stream".into()))?;
        if count == 0 {
            break;
        }

        remaining = remaining
            .checked_sub(count as u64)
            .ok_or_else(|| ImageError::Limit("snapshot expands beyond its disk size".into()))?;
        disk.write_all(&buffer[..count]).map_err(cache_io)?;
        hash.update(&buffer[..count]);
    }

    if decoder.finish().into_inner().stream.is_some() {
        return Err(ImageError::Verification(
            "missing final snapshot record".into(),
        ));
    }

    if remaining != 0 || format!("sha256:{:x}", hash.finalize()) != digest {
        return Err(ImageError::Verification(
            "snapshot disk digest or size".into(),
        ));
    }

    Ok(())
}

const RECORD_BYTES: usize = CHUNK_BYTES + TAG_BYTES as usize;

/// Hand Zstandard only authenticated compressed bytes. A missing stream
/// means the final short record has already passed authentication.
struct Records<R> {
    input: R,
    stream: Option<DecryptorBE32<ChaCha20Poly1305>>,
    buffer: Zeroizing<Vec<u8>>,
    offset: usize,
}

impl<R: Read> Read for Records<R> {
    /// A full record always requires a successor, even if the next record
    /// contains just the final tag. Truncation therefore cannot look like EOF.
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.offset == self.buffer.len() {
            let Some(mut stream) = self.stream.take() else {
                return Ok(0);
            };

            self.buffer.clear();
            self.input
                .by_ref()
                .take(RECORD_BYTES as u64)
                .read_to_end(&mut self.buffer)?;
            if self.buffer.len() == RECORD_BYTES {
                stream
                    .decrypt_next_in_place(&[], &mut *self.buffer)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
                self.stream = Some(stream);
            } else {
                stream
                    .decrypt_last_in_place(&[], &mut *self.buffer)
                    .map_err(|_| io::ErrorKind::InvalidData)?;
            }

            self.offset = 0;
        }

        let count = (&self.buffer[self.offset..]).read(output)?;
        self.offset += count;
        Ok(count)
    }
}
