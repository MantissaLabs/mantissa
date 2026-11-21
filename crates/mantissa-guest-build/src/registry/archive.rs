use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use anyhow::{Context, Result};
use mantissa_guest::artifact::{
    ARTIFACT_TYPE, BootManifest, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE,
};
use oci_client::manifest::{ImageIndexEntry, OciImageIndex};

use super::{SIGNATURE_MEDIA_TYPE, digest, sign_index};
use crate::bundle;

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

    let signature = sign_index(&raw, signing_key, verification_key)?;
    let signature_manifest = serde_json::to_vec(&signature.manifest)?;
    let mut guest = archive_entry(&raw, INDEX_MEDIA_TYPE, ARTIFACT_TYPE)?;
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
            archive_entry(
                &signature_manifest,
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
        signature_manifest.as_slice(),
        signature.config.data.as_ref(),
        signature.layer.data.as_ref(),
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

/// Describes an archive entry without changing or reserializing the bytes it names.
fn archive_entry(bytes: &[u8], media_type: &str, artifact_type: &str) -> Result<ImageIndexEntry> {
    Ok(ImageIndexEntry {
        media_type: media_type.to_owned(),
        digest: digest(bytes),
        size: bytes.len().try_into()?,
        platform: None,
        annotations: None,
        artifact_type: Some(artifact_type.to_owned()),
    })
}

/// Maps a verified or locally computed digest to its canonical OCI archive path.
fn blob_name(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("archive blob digest")?;

    Ok(format!("blobs/sha256/{hex}"))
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
