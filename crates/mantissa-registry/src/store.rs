use std::collections::{HashMap, HashSet};
use std::fs::{self, DirBuilder, File};
use std::io::{self, Seek};
use std::ops::Bound::{Excluded, Included};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use parking_lot::{Mutex, RwLock};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncRead, AsyncSeek, ReadBuf};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::manifest::validate_repository;
use crate::{
    Digest, Error, MAX_MANIFEST_BYTES, ManifestMetadata, ManifestReference, Referrer, Result,
    UploadId,
};

pub(super) mod cleanup;
mod repair;
mod repository;

pub use repair::CachedLayer;
pub(super) type DigestKey = [u8; 32];
pub(super) const MEMBERS: TableDefinition<(&str, DigestKey), u64> = TableDefinition::new("members");
pub(super) const MANIFESTS: TableDefinition<(&str, DigestKey), &[u8]> =
    TableDefinition::new("manifests");
pub(super) const TAGS: TableDefinition<(&str, &str), DigestKey> = TableDefinition::new("tags");
pub(super) const TAG_ORDER: TableDefinition<(&str, &str, &str), ()> =
    TableDefinition::new("tag_order");
pub(super) const REFERRERS: TableDefinition<(&str, DigestKey, DigestKey), ()> =
    TableDefinition::new("referrers");
pub(super) const UPLOADS: TableDefinition<&[u8; 16], &[u8]> = TableDefinition::new("uploads");
pub(super) const UPLOADS_BY_EXPIRY: TableDefinition<(u64, &[u8; 16]), ()> =
    TableDefinition::new("upload_expiry");
pub(super) const COMPLETED_UPLOADS: TableDefinition<&[u8; 16], (&str, DigestKey, u64)> =
    TableDefinition::new("completed_uploads");
pub(super) const COMPLETIONS_BY_EXPIRY: TableDefinition<(u64, &[u8; 16]), ()> =
    TableDefinition::new("completed_upload_expiry");
pub(super) const REPOSITORY_BYTES: TableDefinition<&str, u64> =
    TableDefinition::new("repository_bytes");

/// Local admission limits shared by upload and download operations.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub repository_bytes: u64,
    pub disk_headroom_bytes: u64,
    pub concurrent_transfers: usize,
}

impl Default for Limits {
    /// Allows large layers while keeping disk space available for daemon state and metadata.
    fn default() -> Self {
        Self {
            repository_bytes: 32 * 1024 * 1024 * 1024,
            disk_headroom_bytes: 1024 * 1024 * 1024,
            concurrent_transfers: 16,
        }
    }
}

/// Shares one local catalog and one set of transfer limits across registry requests.
#[derive(Clone)]
pub struct ContentStore(pub(super) Arc<Store>);

pub(super) struct Store {
    pub(super) database: Database,
    pub(super) root: PathBuf,
    pub(super) blobs: PathBuf,
    pub(super) staging: PathBuf,
    pub(super) limits: Limits,
    pub(super) transfers: Arc<Semaphore>,
    pub(super) active_uploads: Mutex<HashSet<UploadId>>,
    pub(super) reservations: Mutex<Reservations>,
    pub(super) manifest_writes: RwLock<()>,
    readers: Arc<Mutex<HashMap<Digest, usize>>>,
}

#[derive(Default)]
pub(super) struct Reservations {
    pub(super) bytes: u64,
    pub(super) by_repository: HashMap<String, u64>,
}

/// Streams one repository member while holding its transfer slot until the reader is dropped.
pub struct Blob {
    pub size: u64,
    file: tokio::fs::File,
    _permit: OwnedSemaphorePermit,
    _reader: BlobReader,
}

struct BlobReader {
    readers: Arc<Mutex<HashMap<Digest, usize>>>,
    digest: Digest,
}

impl Drop for BlobReader {
    /// Allows cleanup to remove a blob after its last open response has finished.
    fn drop(&mut self) {
        let mut readers = self.readers.lock();
        if let Some(count) = readers.get_mut(&self.digest) {
            *count -= 1;
            if *count == 0 {
                readers.remove(&self.digest);
            }
        }
    }
}

impl AsyncRead for Blob {
    /// Streams the verified file without collecting it in the registry process.
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_read(context, buffer)
    }
}

impl AsyncSeek for Blob {
    /// Positions a read at the start of a requested byte range.
    fn start_seek(self: Pin<&mut Self>, position: io::SeekFrom) -> io::Result<()> {
        Pin::new(&mut self.get_mut().file).start_seek(position)
    }

    /// Waits until the underlying file has reached the requested position.
    fn poll_complete(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<u64>> {
        Pin::new(&mut self.get_mut().file).poll_complete(context)
    }
}

/// Returns indexed metadata and the original bytes for an authorized repository lookup.
pub struct StoredManifest {
    pub digest: Digest,
    pub metadata: ManifestMetadata,
    pub body: Blob,
}

/// Returns a bounded referrer page and indicates whether another matching descriptor exists.
#[derive(Debug, Eq, PartialEq)]
pub struct ReferrerPage {
    pub entries: Vec<Referrer>,
    pub more: bool,
}

impl ContentStore {
    /// Opens a private store beneath an existing data directory and repairs interrupted uploads.
    /// Call this on a blocking thread before starting registry requests.
    pub fn open(root: impl AsRef<Path>, limits: Limits) -> Result<Self> {
        if limits.repository_bytes == 0
            || limits.concurrent_transfers == 0
            || limits.concurrent_transfers > Semaphore::MAX_PERMITS
        {
            return Err(Error::Limits);
        }

        let root = root.as_ref();
        let blobs_root = root.join("blobs");
        let blobs = blobs_root.join("sha256");
        let staging = root.join("staging");

        for directory in [root, &blobs_root, &blobs, &staging] {
            private_directory(directory)?;
        }

        if fs::metadata(&blobs)?.dev() != fs::metadata(&staging)?.dev() {
            return Err(Error::State("staging and blobs must share a filesystem"));
        }

        let database = Database::create(root.join("index.redb"))?;
        let write = database.begin_write()?;
        write.open_table(MEMBERS)?;
        write.open_table(MANIFESTS)?;
        repository::open_tag_index(&write)?;
        write.open_table(REFERRERS)?;
        write.open_table(UPLOADS)?;
        write.open_table(UPLOADS_BY_EXPIRY)?;
        write.open_table(COMPLETED_UPLOADS)?;
        write.open_table(COMPLETIONS_BY_EXPIRY)?;
        write.open_table(REPOSITORY_BYTES)?;
        write.open_table(crate::grants::GRANTS)?;
        cleanup::open_cleanup_indexes(&write)?;
        write.commit()?;

        sync_directory(&blobs_root)?;
        sync_directory(root)?;
        let parent = root.parent().filter(|path| !path.as_os_str().is_empty());
        sync_directory(parent.unwrap_or(Path::new(".")))?;

        let store = Self(Arc::new(Store {
            database,
            root: root.to_path_buf(),
            blobs,
            staging,
            limits,
            transfers: Arc::new(Semaphore::new(limits.concurrent_transfers)),
            active_uploads: Mutex::default(),
            reservations: Mutex::default(),
            manifest_writes: RwLock::default(),
            readers: Arc::default(),
        }));
        store.recover_uploads()?;

        Ok(store)
    }

    /// Looks up repository membership without opening the file or consuming a transfer slot.
    pub fn blob_size(&self, repository: &str, digest: Digest) -> Result<Option<u64>> {
        validate_repository(repository)?;

        let read = self.0.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;

        Ok(members
            .get((repository, digest.0))?
            .map(|value| value.value()))
    }

    /// Estimates target disk space for copying a complete repository to another holder.
    pub fn repository_bytes(&self, repository: &str) -> Result<u64> {
        validate_repository(repository)?;
        let read = self.0.database.begin_read()?;
        let sizes = read.open_table(REPOSITORY_BYTES)?;

        Ok(sizes.get(repository)?.map_or(0, |entry| entry.value()))
    }

    /// Checks the file behind a repository member even when replicated metadata is unchanged.
    /// Run this on a blocking thread because it reads the entire file.
    pub fn verify_blob(&self, repository: &str, digest: Digest) -> Result<bool> {
        let Some(size) = self.blob_size(repository, digest)? else {
            return Ok(false);
        };
        let mut file = match File::open(self.blob_path(digest)) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        if file.metadata()?.len() != size {
            return Ok(false);
        }

        Ok(file_digest(&mut file)? == digest)
    }

    /// Lists a bounded page of repository members for bootstrap replication.
    pub fn repository_members(
        &self,
        repository: &str,
        after: Option<Digest>,
        limit: usize,
    ) -> Result<Vec<Digest>> {
        validate_repository(repository)?;
        let read = self.0.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let start = after.map_or(Included((repository, [0; 32])), |digest| {
            Excluded((repository, digest.0))
        });
        let end = Included((repository, [u8::MAX; 32]));

        members
            .range((start, end))?
            .take(limit)
            .map(|entry| {
                let (key, _) = entry?;
                Ok(Digest(key.value().1))
            })
            .collect()
    }

    /// Pages through local content even when this node no longer holds its repository.
    pub fn local_members(
        &self,
        after: Option<(&str, Digest)>,
        limit: usize,
    ) -> Result<Vec<(String, Digest)>> {
        let read = self.0.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let start = after.map_or(Included(("", [0; 32])), |(repository, digest)| {
            Excluded((repository, digest.0))
        });

        members
            .range((start, std::ops::Bound::Unbounded))?
            .take(limit)
            .map(|entry| {
                let (key, _) = entry?;
                let (repository, digest) = key.value();

                Ok((repository.to_owned(), Digest(digest)))
            })
            .collect()
    }

    /// Opens a present blob only if the named repository owns its digest.
    pub fn open_blob(&self, repository: &str, digest: Digest) -> Result<Option<Blob>> {
        let mut readers = self.0.readers.lock();
        self.blob_size(repository, digest)?
            .map(|size| self.open_file(digest, size, &mut readers))
            .transpose()
    }

    /// Resolves a manifest name and its metadata in the same repository snapshot.
    pub fn open_manifest(
        &self,
        repository: &str,
        reference: ManifestReference<'_>,
    ) -> Result<Option<StoredManifest>> {
        let mut readers = self.0.readers.lock();
        let Some((digest, metadata, size)) = self.manifest_info(repository, reference)? else {
            return Ok(None);
        };

        Ok(Some(StoredManifest {
            digest,
            metadata,
            body: self.open_file(digest, size, &mut readers)?,
        }))
    }

    /// Gives manifest HEAD the same identity as GET without taking a body transfer slot.
    pub fn manifest_info(
        &self,
        repository: &str,
        reference: ManifestReference<'_>,
    ) -> Result<Option<(Digest, ManifestMetadata, u64)>> {
        validate_repository(repository)?;
        reference.validate()?;

        let read = self.0.database.begin_read()?;
        let digest = match reference {
            ManifestReference::Digest(digest) => digest,
            ManifestReference::Tag(tag) => {
                let tags = read.open_table(TAGS)?;
                let Some(value) = tags.get((repository, tag))? else {
                    return Ok(None);
                };

                Digest(value.value())
            }
        };

        let manifests = read.open_table(MANIFESTS)?;
        let Some(metadata) = manifests.get((repository, digest.0))? else {
            return Ok(None);
        };

        let members = read.open_table(MEMBERS)?;
        let size = members
            .get((repository, digest.0))?
            .ok_or(Error::State("manifest has no repository membership"))?
            .value();

        Ok(Some((
            digest,
            serde_json::from_slice(metadata.value())?,
            size,
        )))
    }

    /// Pages through this repository's subject links in digest order, including early attachments.
    pub fn referrers(
        &self,
        repository: &str,
        subject: Digest,
        after: Option<Digest>,
        artifact_type: Option<&str>,
        limit: usize,
    ) -> Result<ReferrerPage> {
        self.visible_referrers(repository, subject, after, artifact_type, limit, |_| {
            Ok(true)
        })
    }

    /// Counts only visible attachments toward the page limit and its next digest cursor.
    pub(crate) fn visible_referrers(
        &self,
        repository: &str,
        subject: Digest,
        after: Option<Digest>,
        artifact_type: Option<&str>,
        limit: usize,
        visible: impl Fn(Digest) -> Result<bool>,
    ) -> Result<ReferrerPage> {
        validate_repository(repository)?;

        let read = self.0.database.begin_read()?;
        let links = read.open_table(REFERRERS)?;
        let manifests = read.open_table(MANIFESTS)?;
        let members = read.open_table(MEMBERS)?;
        let start = after.map_or(Included((repository, subject.0, [0; 32])), |digest| {
            Excluded((repository, subject.0, digest.0))
        });
        let end = Included((repository, subject.0, [u8::MAX; 32]));

        let mut entries = Vec::new();
        let mut remaining = MAX_MANIFEST_BYTES - 128;
        for entry in links.range((start, end))? {
            let (key, _) = entry?;
            let (_, _, digest) = key.value();
            if !visible(Digest(digest))? {
                continue;
            }

            let metadata = manifests
                .get((repository, digest))?
                .ok_or(Error::State("referrer has no manifest metadata"))?;
            let metadata: ManifestMetadata = serde_json::from_slice(metadata.value())?;
            let kind = metadata
                .artifact_type
                .filter(|kind| !kind.is_empty())
                .or_else(|| metadata.config.map(|config| config.media_type));
            if let Some(filter) = artifact_type
                && kind.as_deref() != Some(filter)
            {
                continue;
            }
            if entries.len() == limit {
                return Ok(ReferrerPage {
                    entries,
                    more: true,
                });
            }

            let size = members
                .get((repository, digest))?
                .ok_or(Error::State("referrer has no repository membership"))?
                .value();
            let referrer = Referrer {
                digest: Digest(digest),
                size,
                media_type: metadata.media_type,
                artifact_type: kind,
                annotations: metadata.annotations,
            };
            let encoded = serde_json::to_vec(&referrer)?.len() + 1;
            if encoded > remaining && !entries.is_empty() {
                return Ok(ReferrerPage {
                    entries,
                    more: true,
                });
            }

            remaining = remaining.saturating_sub(encoded);
            entries.push(referrer);
        }

        Ok(ReferrerPage {
            entries,
            more: false,
        })
    }

    /// Reserves a bounded transfer slot before opening a body or accepting a request stream.
    pub(super) fn transfer(&self) -> Result<OwnedSemaphorePermit> {
        self.0
            .transfers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::TransferLimit)
    }

    /// Finds the shared file using the binary digest rather than any client-supplied path.
    pub(super) fn blob_path(&self, digest: Digest) -> PathBuf {
        self.0.blobs.join(hex::encode(digest.0))
    }

    /// Opens the file after checking that published membership and physical size agree.
    fn open_file(
        &self,
        digest: Digest,
        size: u64,
        readers: &mut HashMap<Digest, usize>,
    ) -> Result<Blob> {
        let permit = self.transfer()?;
        let file = File::open(self.blob_path(digest))?;
        if file.metadata()?.len() != size {
            return Err(Error::State(
                "stored content length differs from repository metadata",
            ));
        }

        *readers.entry(digest).or_default() += 1;
        Ok(Blob {
            size,
            file: tokio::fs::File::from_std(file),
            _permit: permit,
            _reader: BlobReader {
                readers: self.0.readers.clone(),
                digest,
            },
        })
    }
}

/// Hashes a complete file for upload finalization or for checking a stored replica.
pub(super) fn file_digest(file: &mut File) -> Result<Digest> {
    file.rewind()?;
    let mut hash = Sha256::new();
    io::copy(file, &mut hash)?;

    Ok(Digest(hash.finalize().into()))
}

/// Creates registry directories with owner-only access and rejects symlink substitutions.
fn private_directory(path: &Path) -> Result<()> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = fs::symlink_metadata(path)?;
            if !metadata.is_dir() {
                return Err(Error::State("registry path is not a directory"));
            }

            fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
            Ok(())
        }
        Err(error) => Err(error.into()),
    }
}

/// Makes a newly created or renamed file discoverable after a crash.
pub(super) fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}
