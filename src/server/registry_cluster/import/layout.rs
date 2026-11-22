use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use mantissa_registry::{Descriptor, Digest, MAX_MANIFEST_BYTES, ManifestMetadata};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use tempfile::TempDir;

pub(super) const MAX_ARCHIVE_ENTRIES: usize = 65_536;
const MAX_MANIFEST_DEPTH: usize = 128;

/// Keeps the exact manifest bytes and layer files until the cluster acknowledges publication.
pub(super) struct ImageLayout {
    directory: TempDir,
    pub(super) primary: Digest,
    pub(super) blobs: BTreeMap<Digest, u64>,
    pub(super) manifests: Vec<ImportedManifest>,
}

pub(super) struct ImportedManifest {
    pub(super) digest: Digest,
    pub(super) media_type: String,
    pub(super) size: u64,
}

#[derive(Deserialize)]
struct LayoutHeader {
    #[serde(rename = "imageLayoutVersion")]
    version: String,
}

#[derive(Deserialize)]
struct LayoutIndex {
    #[serde(rename = "schemaVersion")]
    schema_version: u8,
    manifests: Vec<IndexEntry>,
}

#[derive(Deserialize)]
struct IndexEntry {
    #[serde(flatten)]
    descriptor: Descriptor,
    #[serde(default)]
    annotations: BTreeMap<String, String>,
}

struct Graph<'a> {
    directory: &'a Path,
    archived: &'a BTreeMap<Digest, u64>,
    blobs: BTreeMap<Digest, u64>,
    verified_manifests: BTreeMap<Digest, VerifiedManifest>,
    visiting: BTreeSet<Digest>,
    manifests: Vec<ImportedManifest>,
}

struct VerifiedManifest {
    media_type: String,
    subject: Option<Digest>,
}

impl ImageLayout {
    /// Checks archive members and the complete OCI graph before any image can be published.
    pub(super) fn unpack(input: impl Read) -> Result<Self> {
        let directory = tempfile::tempdir()?;
        let root = directory.path();
        let mut archived = BTreeMap::new();
        let mut archive = tar::Archive::new(input);
        for (index, entry) in archive.entries()?.raw(true).enumerate() {
            ensure!(
                index < MAX_ARCHIVE_ENTRIES,
                "OCI archive has too many entries"
            );
            let mut entry = entry?;
            let original = entry.path()?;
            let path = relative_path(&original)?;
            if entry.header().entry_type().is_dir() {
                continue;
            }
            ensure!(
                entry.header().entry_type().is_file(),
                "OCI archive entries must be regular files or directories"
            );

            if path == Path::new("index.json") || path == Path::new("oci-layout") {
                ensure!(
                    entry.size() <= MAX_MANIFEST_BYTES as u64,
                    "OCI layout metadata exceeds its byte limit"
                );
                let mut output = File::create_new(root.join(path))?;
                let size = entry.size();
                ensure!(
                    io::copy(&mut entry, &mut output)? == size,
                    "OCI archive metadata is truncated"
                );
                continue;
            }

            let Ok(name) = path.strip_prefix("blobs/sha256") else {
                continue;
            };
            let name = name.to_str().context("invalid OCI blob filename")?;
            let digest: Digest = format!("sha256:{name}").parse()?;
            let size = entry.size();
            let mut output = File::create_new(blob_path(root, digest))?;
            copy_blob(&mut entry, &mut output, digest, size)?;
            archived.insert(digest, size);
        }
        // Drain tar padding through the byte limit enforced by the admin stream.
        io::copy(&mut archive.into_inner(), &mut io::sink())?;

        let header: LayoutHeader = serde_json::from_reader(File::open(root.join("oci-layout"))?)?;
        ensure!(
            header.version == "1.0.0",
            "unsupported OCI image layout version"
        );
        let index: LayoutIndex = serde_json::from_reader(File::open(root.join("index.json"))?)?;
        ensure!(
            index.schema_version == 2,
            "unsupported OCI layout index schema"
        );
        let primary_entry = primary_image(&index.manifests)?;
        let primary = primary_entry.clone();
        let roots = index
            .manifests
            .into_iter()
            .map(|entry| entry.descriptor)
            .collect();

        Self::from_verified_image_files(directory, &primary, roots, archived)
    }

    /// Builds the order in which to publish the verified files. Registry
    /// publication needs the platform manifests before the index that names them.
    pub(super) fn from_verified_image_files(
        directory: TempDir,
        primary: &Descriptor,
        roots: Vec<Descriptor>,
        archived: BTreeMap<Digest, u64>,
    ) -> Result<Self> {
        let primary_digest = primary.digest.parse()?;

        let mut graph = Graph {
            directory: directory.path(),
            archived: &archived,
            blobs: BTreeMap::new(),
            verified_manifests: BTreeMap::new(),
            visiting: BTreeSet::new(),
            manifests: Vec::new(),
        };
        graph.visit_manifest(primary, 0)?;
        let mut related = graph.verified_manifests.keys().copied().collect();
        for entry in &roots {
            graph.visit_manifest(entry, 0)?;
        }
        for entry in &roots {
            graph.require_related(entry.digest.parse()?, &mut related)?;
        }
        let Graph {
            blobs, manifests, ..
        } = graph;

        Ok(Self {
            directory,
            primary: primary_digest,
            blobs,
            manifests,
        })
    }

    /// Finds the temporary file already checked against this digest.
    pub(super) fn path(&self, digest: Digest) -> PathBuf {
        blob_path(self.directory.path(), digest)
    }
}

impl Graph<'_> {
    /// Lists each manifest after the manifests it depends on. For example,
    /// a signature goes after the image it signs. Rejects loops between manifests.
    fn visit_manifest(&mut self, descriptor: &Descriptor, depth: usize) -> Result<()> {
        ensure!(depth < MAX_MANIFEST_DEPTH, "OCI manifest graph is too deep");
        let digest = self.check_size(descriptor)?;
        if let Some(manifest) = self.verified_manifests.get(&digest) {
            ensure!(
                manifest.media_type == descriptor.media_type,
                "OCI descriptors disagree about the media type of {digest}"
            );
            return Ok(());
        }
        ensure!(
            self.visiting.insert(digest),
            "OCI manifest graph contains a cycle at {digest}"
        );
        ensure!(
            descriptor.size <= MAX_MANIFEST_BYTES as u64,
            "OCI manifest {digest} exceeds its byte limit"
        );
        let bytes = fs::read(blob_path(self.directory, digest))?;
        let metadata = ManifestMetadata::parse(&descriptor.media_type, &bytes)
            .with_context(|| format!("invalid OCI manifest {digest}"))?;

        for blob in metadata.config.iter().chain(&metadata.layers) {
            let digest = self.check_size(blob)?;
            self.blobs.insert(digest, blob.size);
        }
        for child in metadata.manifests.iter().chain(&metadata.subject) {
            self.visit_manifest(child, depth + 1)?;
        }

        self.visiting.remove(&digest);
        let subject = metadata
            .subject
            .map(|subject| subject.digest.parse())
            .transpose()?;
        self.verified_manifests.insert(
            digest,
            VerifiedManifest {
                media_type: descriptor.media_type.clone(),
                subject,
            },
        );
        self.manifests.push(ImportedManifest {
            digest,
            media_type: descriptor.media_type.clone(),
            size: descriptor.size,
        });

        Ok(())
    }

    /// Rejects unrelated archive entries so one import cannot expose another release by digest.
    fn require_related(&self, digest: Digest, related: &mut BTreeSet<Digest>) -> Result<()> {
        let mut attachment = digest;
        let mut checked = Vec::new();
        while !related.contains(&attachment) {
            let manifest = self
                .verified_manifests
                .get(&attachment)
                .with_context(|| format!("OCI archive is missing attachment {attachment}"))?;
            let subject = manifest.subject.with_context(|| {
                format!("OCI archive entry {digest} is unrelated to its primary image")
            })?;
            checked.push(attachment);
            attachment = subject;
        }
        related.extend(checked);

        Ok(())
    }

    /// Requires every descriptor to match a verified file before the importer can route it.
    fn check_size(&self, descriptor: &Descriptor) -> Result<Digest> {
        let digest = descriptor.digest.parse()?;
        let size = self
            .archived
            .get(&digest)
            .with_context(|| format!("OCI archive is missing {digest}"))?;
        ensure!(
            *size == descriptor.size,
            "OCI descriptor size does not match {digest}"
        );

        Ok(digest)
    }
}

/// Selects the sole image or the one named entry when the index also carries signatures.
fn primary_image(entries: &[IndexEntry]) -> Result<&Descriptor> {
    if let [entry] = entries {
        return Ok(&entry.descriptor);
    }
    let mut named = entries.iter().filter(|entry| {
        entry
            .annotations
            .contains_key("org.opencontainers.image.ref.name")
    });
    let entry = named
        .next()
        .context("OCI archive must name one primary image")?;
    ensure!(
        named.next().is_none(),
        "OCI archive names more than one primary image"
    );

    Ok(&entry.descriptor)
}

/// Accepts ordinary relative paths and rejects traversal even for entries the importer skips.
fn relative_path(path: &Path) -> Result<PathBuf> {
    let mut relative = PathBuf::new();
    for part in path.components() {
        match part {
            Component::Normal(name) => relative.push(name),
            Component::CurDir => {}
            _ => anyhow::bail!("invalid OCI archive path {}", path.display()),
        }
    }

    Ok(relative)
}

/// Maps a verified SHA-256 digest to a flat file inside the private import directory.
pub(super) fn blob_path(root: &Path, digest: Digest) -> PathBuf {
    root.join(digest.to_string().replace(':', "-"))
}

/// Checks the filename digest while writing each blob with bounded memory.
fn copy_blob(
    mut source: impl Read,
    mut output: impl Write,
    digest: Digest,
    size: u64,
) -> Result<()> {
    let mut buffer = [0u8; 64 * 1024];
    let mut hasher = Sha256::new();
    let mut received = 0u64;
    loop {
        let count = source.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        output.write_all(&buffer[..count])?;
        hasher.update(&buffer[..count]);
        received += count as u64;
    }
    ensure!(received == size, "OCI archive blob {digest} is truncated");
    ensure!(
        format!("sha256:{:x}", hasher.finalize()) == digest.to_string(),
        "OCI archive blob {digest} has the wrong digest"
    );

    Ok(())
}
