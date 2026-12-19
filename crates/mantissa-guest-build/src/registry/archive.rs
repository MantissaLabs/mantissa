use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use anyhow::{Context, Result, ensure};
use mantissa_guest::artifact::{
    ARTIFACT_TYPE, BootIndex, BootManifest, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE,
    MAX_INITRAMFS_BYTES, MAX_KERNEL_BYTES,
};
use oci_client::manifest::{ImageIndexEntry, OciImageIndex, OciImageManifest};

use super::{
    BootSignature, SIGNATURE_MEDIA_TYPE, digest, index_entry, signature_artifact,
    verify_index_signature,
};
use crate::bundle;

const MAX_ARCHIVE_FILES: usize = 32;
const MAX_METADATA_BYTES: u64 = 1024 * 1024;
const MAX_ARCHIVE_BYTES: u64 =
    2 * (MAX_KERNEL_BYTES + MAX_INITRAMFS_BYTES) + 8 * MAX_METADATA_BYTES;

/// Packages the unchanged signed index and its signature in an OCI archive with both platforms.
pub fn write_signed_archive(
    layout: &Path,
    destination: &Path,
    signing_key: &Path,
    verification_key: &Path,
) -> Result<String> {
    let raw = fs::read(layout.join("index.json"))?;
    let index = bundle::verify_index(layout, &raw)?;
    index.select("x86_64")?;
    index.select("aarch64")?;

    let signature = signature_artifact(&raw, signing_key, verification_key)?;
    let mut guest = index_entry(&raw, INDEX_MEDIA_TYPE, ARTIFACT_TYPE)?;
    guest.annotations = Some(BTreeMap::from([(
        "org.opencontainers.image.ref.name".to_owned(),
        "guest".to_owned(),
    )]));
    let guest_digest = guest.digest.clone();
    let root = OciImageIndex {
        schema_version: 2,
        media_type: Some(INDEX_MEDIA_TYPE.to_owned()),
        manifests: vec![
            guest,
            index_entry(
                &signature.manifest,
                MANIFEST_MEDIA_TYPE,
                SIGNATURE_MEDIA_TYPE,
            )?,
        ],
        artifact_type: None,
        annotations: None,
    };

    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut output = tempfile::NamedTempFile::new_in(parent)?;
    let mut archive = tar::Builder::new(output.as_file_mut());
    append_bytes(&mut archive, "index.json", &serde_json::to_vec(&root)?)?;
    append_bytes(
        &mut archive,
        "oci-layout",
        br#"{"imageLayoutVersion":"1.0.0"}"#,
    )?;

    let mut saved = BTreeSet::new();
    for bytes in [
        raw.as_slice(),
        signature.manifest.as_slice(),
        signature.config.as_slice(),
        signature.layer.as_slice(),
    ] {
        let identity = digest(bytes);
        if saved.insert(identity.clone()) {
            append_bytes(&mut archive, &blob_name(&identity)?, bytes)?;
        }
    }
    for platform in &index.manifests {
        let descriptor = platform.descriptor();
        let manifest_file = bundle::blob_path(layout, &descriptor)?;
        let manifest: BootManifest = serde_json::from_reader(File::open(&manifest_file)?)?;
        if saved.insert(descriptor.digest.clone()) {
            let name = blob_name(&descriptor.digest)?;
            append(
                &mut archive,
                &name,
                descriptor.size,
                File::open(manifest_file)?,
            )?;
        }
        for content in std::iter::once(&manifest.config).chain(&manifest.layers) {
            if saved.insert(content.digest.clone()) {
                let name = blob_name(&content.digest)?;
                let file = File::open(bundle::blob_path(layout, content)?)?;
                append(&mut archive, &name, content.size, file)?;
            }
        }
    }

    archive.into_inner()?;
    output.as_file().sync_all()?;
    output
        .persist_noclobber(destination)
        .map_err(|error| error.error)?;

    Ok(guest_digest)
}

/// Retains the original OCI bytes so re-encoding JSON cannot change a published digest.
pub(super) struct SignedGuest {
    pub index: BootIndex,
    pub raw_index: Vec<u8>,
    pub signature: BootSignature,
}

/// Verifies both architectures and their signed index before an offline
/// installation or a registry upload can use any files from the archive.
pub(super) fn read_signed_archive(
    source: &Path,
    directory: &Path,
    key: &Path,
) -> Result<SignedGuest> {
    unpack_files(source, directory)?;

    let envelope: OciImageIndex =
        serde_json::from_reader(File::open(directory.join("index.json"))?)?;
    let [guest, attachment] = envelope.manifests.as_slice() else {
        anyhow::bail!("guest archive must contain a guest index and its signature");
    };
    ensure!(
        guest.artifact_type.as_deref() == Some(ARTIFACT_TYPE),
        "guest archive does not name a boot index"
    );
    let raw_index = read_metadata(directory, &guest.digest, guest.size.try_into()?)?;
    let signature = read_archive_signature(directory, guest, attachment)?;
    verify_index_signature(key, &raw_index, &signature.layer)?;

    let index = bundle::verify_index(directory, &raw_index)?;
    index.select("aarch64")?;
    index.select("x86_64")?;

    Ok(SignedGuest {
        index,
        raw_index,
        signature,
    })
}

/// Verifies the signed release offline and prepares its native files for local VM tests.
pub fn unpack_signed_archive(source: &Path, destination: &Path, key: &Path) -> Result<()> {
    ensure!(
        !destination.exists(),
        "guest output directory already exists"
    );
    let parent = destination
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let archive = tempfile::tempdir_in(parent)?;
    let SignedGuest {
        index,
        raw_index,
        signature,
    } = read_signed_archive(source, archive.path(), key)?;

    let platform = index.select(std::env::consts::ARCH)?.descriptor();
    let manifest_path = bundle::blob_path(archive.path(), &platform)?;
    let manifest: BootManifest = serde_json::from_reader(File::open(&manifest_path)?)?;

    let output = tempfile::tempdir_in(parent)?;
    let layout = output.path().join("oci");
    fs::create_dir_all(layout.join("blobs/sha256"))?;
    fs::write(layout.join("index.json"), &raw_index)?;
    fs::write(output.path().join("index.json"), &raw_index)?;
    fs::write(output.path().join("signature.json"), signature.layer)?;
    fs::copy(key, output.path().join("verification-key.pem"))?;
    fs::hard_link(&manifest_path, layout.join(blob_name(&platform.digest)?))?;
    fs::hard_link(&manifest_path, output.path().join("manifest.json"))?;

    let configuration_path = bundle::blob_path(archive.path(), &manifest.config)?;
    let configuration: mantissa_guest::artifact::BootConfiguration =
        serde_json::from_reader(File::open(&configuration_path)?)?;
    for (name, descriptor) in [
        ("boot.json", &manifest.config),
        ("kernel", &configuration.kernel),
        ("kernel.config", &configuration.kernel_configuration),
        ("initramfs.cpio", &configuration.initramfs),
    ] {
        let source = bundle::blob_path(archive.path(), descriptor)?;
        fs::hard_link(&source, layout.join(blob_name(&descriptor.digest)?))?;
        fs::hard_link(&source, output.path().join(name))?;
    }
    fs::rename(output.path(), destination)?;

    Ok(())
}

/// Extracts only ordinary OCI files to a private directory and bounds disk use.
fn unpack_files(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination.join("blobs/sha256"))?;
    let mut archive = tar::Archive::new(File::open(source)?);
    let mut total = 0u64;

    for (index, entry) in archive.entries()?.enumerate() {
        ensure!(
            index < MAX_ARCHIVE_FILES,
            "guest archive has too many files"
        );
        let mut entry = entry?;
        ensure!(
            entry.header().entry_type().is_file(),
            "guest archive entries must be files"
        );
        let path = entry.path()?.into_owned();
        let name = path.to_str().context("guest archive path must be UTF-8")?;
        let limit = match name {
            "index.json" | "oci-layout" => MAX_METADATA_BYTES,
            _ => {
                let hex = name
                    .strip_prefix("blobs/sha256/")
                    .context("unexpected guest archive path")?;
                ensure!(valid_digest_hex(hex), "invalid guest archive blob path");
                MAX_INITRAMFS_BYTES
            }
        };
        ensure!(
            entry.size() <= limit,
            "guest archive file exceeds its byte limit"
        );
        total = total
            .checked_add(entry.size())
            .context("guest archive size overflow")?;
        ensure!(
            total <= MAX_ARCHIVE_BYTES,
            "guest archive exceeds its byte limit"
        );

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination.join(path))?;
        io::copy(&mut entry, &mut file)?;
    }

    Ok(())
}

/// Reads the attached signature after confirming that it names this exact guest index.
fn read_archive_signature(
    layout: &Path,
    guest: &ImageIndexEntry,
    attachment: &ImageIndexEntry,
) -> Result<BootSignature> {
    let raw = read_metadata(layout, &attachment.digest, attachment.size.try_into()?)?;
    let signature: OciImageManifest = serde_json::from_slice(&raw)?;
    let subject = signature
        .subject
        .context("guest signature has no subject")?;
    ensure!(
        subject.digest == guest.digest && subject.size == guest.size,
        "guest signature names a different index"
    );
    ensure!(
        signature.artifact_type.as_deref() == Some(SIGNATURE_MEDIA_TYPE),
        "guest attachment is not a signature"
    );
    let [layer] = signature.layers.as_slice() else {
        anyhow::bail!("guest signature must contain a single bundle");
    };

    ensure!(
        layer.media_type == SIGNATURE_MEDIA_TYPE,
        "invalid guest signature layer"
    );
    let config = signature.config;

    Ok(BootSignature {
        manifest: raw,
        config: read_metadata(layout, &config.digest, config.size.try_into()?)?,
        layer: read_metadata(layout, &layer.digest, layer.size.try_into()?)?,
    })
}

/// Checks metadata against its archive descriptor before parsing it or using its bytes.
fn read_metadata(layout: &Path, expected: &str, size: u64) -> Result<Vec<u8>> {
    let path = layout.join(blob_name(expected)?);
    ensure!(
        size <= MAX_METADATA_BYTES,
        "guest metadata exceeds its byte limit"
    );
    ensure!(
        fs::metadata(&path)?.len() == size,
        "guest metadata size mismatch"
    );
    let bytes = fs::read(path)?;
    ensure!(digest(&bytes) == expected, "guest metadata digest mismatch");

    Ok(bytes)
}

/// Maps a verified or locally computed digest to its canonical OCI archive path.
fn blob_name(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("archive blob digest")?;
    ensure!(valid_digest_hex(hex), "invalid SHA-256 archive blob digest");

    Ok(format!("blobs/sha256/{hex}"))
}

/// Accepts only digest filenames so archive entries cannot leave the extraction directory.
fn valid_digest_hex(hex: &str) -> bool {
    hex.len() == 64 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Writes small generated metadata with the same archive headers as the streamed boot files.
fn append_bytes(archive: &mut tar::Builder<impl Write>, name: &str, bytes: &[u8]) -> Result<()> {
    append(archive, name, bytes.len() as u64, bytes)
}

/// Copies one archive member with fixed permissions and no local filesystem metadata.
fn append(
    archive: &mut tar::Builder<impl Write>,
    name: &str,
    size: u64,
    data: impl Read,
) -> Result<()> {
    let mut header = tar::Header::new_ustar();
    header.set_size(size);
    header.set_mode(0o644);
    archive.append_data(&mut header, name, data)?;

    Ok(())
}
