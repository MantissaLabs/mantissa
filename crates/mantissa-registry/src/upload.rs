use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{ReadableDatabase, ReadableTable, WriteTransaction};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::runtime::Handle;
use tokio::sync::oneshot;

use super::store::cleanup::{PENDING_PUBLICATIONS, record_blob_upload, record_manifest};
use super::store::{
    COMPLETED_UPLOADS, COMPLETIONS_BY_EXPIRY, MANIFESTS, MEMBERS, REFERRERS, REPOSITORY_BYTES,
    TAG_ORDER, TAGS, UPLOADS, UPLOADS_BY_EXPIRY, file_digest, sync_directory,
};
use crate::manifest::validate_repository;
use crate::{
    ContentStore, Digest, Error, MAX_MANIFEST_BYTES, ManifestMetadata, ManifestReference, Result,
    UploadId,
};

const BUFFER_BYTES: usize = 64 * 1024;
pub const UPLOAD_LIFETIME_SECS: u64 = 24 * 60 * 60;

#[derive(Deserialize, Serialize)]
struct Upload {
    repository: String,
    offset: u64,
    last_activity: u64,
    pending: Option<Publication>,
}

#[derive(Deserialize, Serialize)]
struct Publication {
    digest: [u8; 32],
    manifest: Option<ManifestPublication>,
}

#[derive(Deserialize, Serialize)]
struct ManifestPublication {
    media_type: String,
    tag: Option<String>,
}

struct UploadClaim<'a> {
    store: &'a ContentStore,
    id: UploadId,
}

struct Reservation<'a> {
    store: &'a ContentStore,
    repository: &'a str,
    bytes: u64,
}

/// Request bounds for a blob upload part. HTTP bodies may carry neither bound.
pub(crate) struct UploadPart {
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

impl ContentStore {
    /// Creates a durable empty upload so any later request can look up its offset.
    pub fn begin_upload(&self, repository: &str) -> Result<UploadId> {
        validate_repository(repository)?;
        let _transfer = self.transfer()?;

        self.create_upload_record(
            &Upload {
                repository: repository.to_owned(),
                offset: 0,
                last_activity: crate::grants::now(),
                pending: None,
            },
            &[],
        )
    }

    /// Returns the offset acknowledged by Redb and checks that the session belongs to this repository.
    pub fn upload_offset(&self, repository: &str, id: UploadId) -> Result<u64> {
        Ok(self.upload(repository, id)?.offset)
    }

    /// Recovers a finalized blob when the client retries before its replicas have committed.
    pub fn completed_upload(&self, repository: &str, id: UploadId) -> Result<Option<Digest>> {
        let read = self.0.database.begin_read()?;
        let completions = read.open_table(COMPLETED_UPLOADS)?;
        let Some(completion) = completions.get(id.as_bytes())? else {
            return Ok(None);
        };
        let (name, digest, expiry) = completion.value();
        if name != repository {
            return Ok(None);
        }
        if expiry <= crate::grants::now() {
            return Ok(None);
        }

        Ok(Some(Digest(digest)))
    }

    /// Streams one exact-size part and acknowledges its new offset after syncing the file.
    /// Callers with an unknown total length can append bounded parts as they receive them.
    pub async fn append_upload<R>(
        &self,
        repository: &str,
        id: UploadId,
        offset: u64,
        length: u64,
        reader: R,
    ) -> Result<u64>
    where
        R: AsyncRead + Send + Unpin + 'static,
    {
        let part = UploadPart {
            offset: Some(offset),
            length: Some(length),
        };
        self.write_upload(repository, id, part, None, reader).await
    }

    /// Holds the session through an HTTP part and its optional final digest check.
    pub(crate) async fn write_upload<R>(
        &self,
        repository: &str,
        id: UploadId,
        part: UploadPart,
        digest: Option<Digest>,
        mut reader: R,
    ) -> Result<u64>
    where
        R: AsyncRead + Send + Unpin + 'static,
    {
        validate_repository(repository)?;
        let transfer = self.transfer()?;
        let repository = repository.to_owned();
        let store = self.clone();
        let runtime = Handle::current();
        let (mut result, completion) = oneshot::channel();

        // The blocking worker owns the claim through cleanup even if the request is dropped.
        tokio::task::spawn_blocking(move || {
            let outcome = store.write_upload_part(&repository, id, part, digest, |buffer| {
                runtime.block_on(async {
                    tokio::select! {
                        biased;
                        _ = result.closed() => Err(io::ErrorKind::ConnectionAborted.into()),
                        read = reader.read(buffer) => read,
                    }
                })
            });

            // The caller may reopen the registry as soon as it receives the result.
            // Drop the worker's store handle first so it cannot keep Redb locked.
            drop(store);
            drop(transfer);
            let _ = result.send(outcome);
        });

        completion
            .await
            .map_err(|_| Error::State("upload worker stopped"))?
    }

    /// Verifies the complete staging file and publishes its membership before acknowledging it.
    pub fn finish_upload(
        &self,
        repository: &str,
        id: UploadId,
        size: u64,
        digest: Digest,
    ) -> Result<()> {
        let _transfer = self.transfer()?;
        let _claim = self.claim(id)?;
        let mut upload = self.upload(repository, id)?;
        if upload.offset != size {
            return Err(Error::SizeMismatch);
        }

        if let Some(publication) = &upload.pending {
            if publication.digest != digest.0 || publication.manifest.is_some() {
                return Err(Error::Finalizing);
            }
        } else {
            let previous_expiry = upload.expiry();
            let mut file = self.staging_file(id, size)?;
            upload.verify_blob(&mut file, digest)?;
            let write = self.0.database.begin_write()?;
            save_upload(&write, id, &upload, previous_expiry)?;
            write.commit()?;
        }

        self.publish(id, &upload, None)
    }

    /// Releases an abandoned session and its quota charge. An already-verified intent must finish.
    pub fn cancel_upload(&self, repository: &str, id: UploadId) -> Result<()> {
        let _transfer = self.transfer()?;
        let _claim = self.claim(id)?;
        let upload = self.upload(repository, id)?;

        self.release_upload(id, &upload)
    }

    /// Releases a bounded batch of expired sessions, rechecking activity under each upload claim.
    pub fn expire_uploads(&self, cutoff: SystemTime, limit: usize) -> Result<usize> {
        let cutoff = cutoff
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let expired = {
            let read = self.0.database.begin_read()?;
            let index = read.open_table(UPLOADS_BY_EXPIRY)?;
            let mut expired = Vec::new();
            for entry in index.range(..=(cutoff, &[u8::MAX; 16]))?.take(limit) {
                let (key, _) = entry?;
                let (_, id) = key.value();
                expired.push(UploadId::from_bytes(*id));
            }

            expired
        };

        let mut released = 0;
        for id in expired {
            let _claim = match self.claim(id) {
                Ok(claim) => claim,
                Err(Error::UploadBusy) => continue,
                Err(error) => return Err(error),
            };
            let Some(upload) = self.load_upload(id)? else {
                continue;
            };
            if upload.expired_at(cutoff) {
                self.release_upload(id, &upload)?;
                released += 1;
            }
        }

        Ok(released)
    }

    /// Stores exact manifest bytes and atomically indexes their name, descriptors, and subject.
    pub fn put_manifest(
        &self,
        repository: &str,
        reference: ManifestReference<'_>,
        media_type: &str,
        bytes: &[u8],
    ) -> Result<Digest> {
        let metadata = ManifestMetadata::parse(media_type, bytes)?;
        let _manifest = self.0.manifest_writes.read();
        self.store_manifest(repository, reference, bytes, metadata)
    }

    /// Keeps the manifest's children available from validation through the durable publication.
    pub(crate) fn publish_manifest(
        &self,
        repository: &str,
        reference: ManifestReference<'_>,
        bytes: &[u8],
        metadata: ManifestMetadata,
    ) -> Result<Digest> {
        let _manifest = self.0.manifest_writes.read();
        self.verify_manifest_children(repository, &metadata)?;
        self.store_manifest(repository, reference, bytes, metadata)
    }

    /// Saves the verified intent before installing manifest bytes and their repository indexes.
    fn store_manifest(
        &self,
        repository: &str,
        reference: ManifestReference<'_>,
        bytes: &[u8],
        metadata: ManifestMetadata,
    ) -> Result<Digest> {
        validate_repository(repository)?;
        reference.validate()?;
        let _transfer = self.transfer()?;
        let digest = Digest::of(bytes);

        let tag = match reference {
            ManifestReference::Digest(expected) if expected != digest => {
                return Err(Error::DigestMismatch);
            }
            ManifestReference::Digest(_) => None,
            ManifestReference::Tag(tag) => Some(tag.to_owned()),
        };
        let upload = Upload {
            repository: repository.to_owned(),
            offset: bytes.len() as u64,
            last_activity: crate::grants::now(),
            pending: Some(Publication {
                digest: digest.0,
                manifest: Some(ManifestPublication {
                    media_type: metadata.media_type.clone(),
                    tag,
                }),
            }),
        };

        let id = self.create_upload_record(&upload, bytes)?;
        self.publish(id, &upload, Some(metadata))?;

        Ok(digest)
    }

    /// Restores acknowledged offsets and completes verified intents before the store serves reads.
    pub(super) fn recover_uploads(&self) -> Result<()> {
        let now = crate::grants::now();
        let mut pending = Vec::new();
        let read = self.0.database.begin_read()?;
        let uploads = read.open_table(UPLOADS)?;
        for entry in uploads.iter()? {
            let (id, value) = entry?;
            let id = UploadId::from_bytes(*id.value());
            let upload: Upload = serde_json::from_slice(value.value())?;
            if upload.pending.is_some() {
                pending.push((id, upload));
            } else if !upload.expired_at(now) {
                self.staging_file(id, upload.offset)?;
            }
        }
        drop(uploads);
        drop(read);

        for (id, upload) in pending {
            match self.publish(id, &upload, None) {
                Ok(()) | Err(Error::ImmutableTag) => {}
                Err(error) => return Err(error),
            }
        }

        let read = self.0.database.begin_read()?;
        let uploads = read.open_table(UPLOADS)?;
        for entry in fs::read_dir(&self.0.staging)? {
            let entry = entry?;
            let name = entry.file_name();
            let id = name.to_str().and_then(|name| name.parse::<UploadId>().ok());
            if let Some(id) = id
                && uploads.get(id.as_bytes())?.is_some()
            {
                continue;
            }

            fs::remove_file(entry.path())?;
        }
        sync_directory(&self.0.staging)?;

        Ok(())
    }

    /// Persists the staging name and bytes before saving the session that refers to them.
    fn create_upload_record(&self, upload: &Upload, bytes: &[u8]) -> Result<UploadId> {
        let _reservation = self.reserve(&upload.repository, upload.offset)?;
        let id = UploadId::new_v4();
        let path = self.staging_path(id);

        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        let staged = file
            .write_all(bytes)
            .and_then(|()| file.sync_all())
            .and_then(|()| sync_directory(&self.0.staging));
        if let Err(error) = staged {
            fs::remove_file(&path)?;
            return Err(error.into());
        }

        let write = self.0.database.begin_write()?;
        save_upload(&write, id, upload, None)?;
        change_repository_bytes(&write, &upload.repository, upload.offset, u64::checked_add)?;
        write.commit()?;

        Ok(id)
    }

    /// Advances the durable offset only after a complete part and any final digest check.
    fn write_upload_part(
        &self,
        repository: &str,
        id: UploadId,
        part: UploadPart,
        digest: Option<Digest>,
        mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
    ) -> Result<u64> {
        let _claim = self.claim(id)?;
        let mut upload = self.upload(repository, id)?;
        if let Some(pending) = &upload.pending {
            if pending.manifest.is_some() || digest != Some(Digest(pending.digest)) {
                return Err(Error::Finalizing);
            }
            if part.length.unwrap_or(0) != 0 || read(&mut [0])? != 0 {
                return Err(Error::Finalizing);
            }

            self.publish(id, &upload, None)?;
            return Ok(upload.offset);
        }

        let offset = upload.offset;
        let previous_expiry = upload.expiry();
        if let Some(expected) = part.offset
            && expected != offset
        {
            return Err(Error::Offset { expected: offset });
        }

        let mut reservation = self.reserve(repository, part.length.unwrap_or(0))?;
        let mut file = self.staging_file(id, offset)?;
        let result = write_part(&mut file, part.length, &mut read, |bytes| {
            reservation.grow(bytes)
        })
        .and_then(|length| {
            upload.offset = offset.checked_add(length).ok_or(Error::RepositoryQuota)?;
            if let Some(digest) = digest {
                upload.verify_blob(&mut file, digest)?;
            }

            Ok(length)
        });
        let length = match result {
            Ok(length) => length,
            Err(error) => {
                file.set_len(offset)?;
                file.sync_all()?;
                return Err(error);
            }
        };

        // An error during commit can be ambiguous. Leave the synced bytes for offset recovery.
        upload.last_activity = crate::grants::now();
        let write = self.0.database.begin_write()?;
        save_upload(&write, id, &upload, previous_expiry)?;
        change_repository_bytes(&write, repository, length, u64::checked_add)?;
        write.commit()?;

        if upload.pending.is_some() {
            self.publish(id, &upload, None)?;
        }

        Ok(upload.offset)
    }

    /// Moves a verified file into place and commits all repository indexes in one transaction.
    fn publish(
        &self,
        id: UploadId,
        upload: &Upload,
        metadata: Option<ManifestMetadata>,
    ) -> Result<()> {
        let publication = upload
            .pending
            .as_ref()
            .ok_or(Error::State("publication intent is missing"))?;
        let digest = Digest(publication.digest);
        let staging = self.staging_path(id);
        let target = self.blob_path(digest);

        // Holding the write transaction also serializes deduplication of the same digest.
        let write = self.0.database.begin_write()?;
        if tag_is_already_bound(&write, upload, publication)? {
            // Forget the rejected upload before unlinking its bytes so recovery can clean any orphan.
            change_repository_bytes(&write, &upload.repository, upload.offset, u64::checked_sub)?;
            write.open_table(UPLOADS)?.remove(id.as_bytes())?;
            write
                .open_table(PENDING_PUBLICATIONS)?
                .remove(id.as_bytes())?;
            write.commit()?;
            remove_if_present(&staging)?;
            sync_directory(&self.0.staging)?;

            return Err(Error::ImmutableTag);
        }

        match fs::metadata(&target) {
            Ok(metadata) if metadata.len() == upload.offset => remove_if_present(&staging)?,
            Ok(_) => {
                return Err(Error::State(
                    "shared content length differs from verified upload",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if fs::metadata(&staging)?.len() != upload.offset {
                    return Err(Error::State("staging file differs from verified upload"));
                }
                fs::rename(&staging, &target)?;
            }
            Err(error) => return Err(error.into()),
        }
        sync_directory(&self.0.blobs)?;
        sync_directory(&self.0.staging)?;

        let key = (upload.repository.as_str(), digest.0);
        let mut members = write.open_table(MEMBERS)?;
        if members.insert(key, upload.offset)?.is_some() {
            change_repository_bytes(&write, key.0, upload.offset, u64::checked_sub)?;
        }
        drop(members);

        if let Some(manifest) = &publication.manifest {
            let metadata = match metadata {
                Some(metadata) => metadata,
                None => {
                    if upload.offset > MAX_MANIFEST_BYTES as u64 {
                        return Err(Error::State("pending manifest exceeds its byte limit"));
                    }
                    let bytes = fs::read(&target)?;
                    ManifestMetadata::parse(&manifest.media_type, &bytes)?
                }
            };
            index_manifest(&write, key, manifest, &metadata)?;
        } else {
            record_blob_upload(&write, key)?;
            save_completion(&write, id, key)?;
        }
        write.open_table(UPLOADS)?.remove(id.as_bytes())?;
        write
            .open_table(PENDING_PUBLICATIONS)?
            .remove(id.as_bytes())?;
        write.commit()?;

        Ok(())
    }

    /// Rejects overlapping requests for the same session while leaving other sessions independent.
    fn claim(&self, id: UploadId) -> Result<UploadClaim<'_>> {
        if !self.0.active_uploads.lock().insert(id) {
            return Err(Error::UploadBusy);
        }

        Ok(UploadClaim { store: self, id })
    }

    /// Accounts for all concurrent reservations before a request can grow a staging file.
    fn reserve<'a>(&'a self, repository: &'a str, bytes: u64) -> Result<Reservation<'a>> {
        let mut reservation = Reservation {
            store: self,
            repository,
            bytes: 0,
        };
        reservation.grow(bytes)?;

        Ok(reservation)
    }

    /// Checks a new reservation against repository quota and filesystem headroom.
    fn reserve_bytes(&self, repository: &str, bytes: u64) -> Result<()> {
        let mut state = self.0.reservations.lock();
        let read = self.0.database.begin_read()?;
        let table = read.open_table(REPOSITORY_BYTES)?;
        let durable = table.get(repository)?.map_or(0, |entry| entry.value());
        let reserved = state.by_repository.get(repository).copied().unwrap_or(0);
        let repository_remaining = self
            .0
            .limits
            .repository_bytes
            .saturating_sub(durable)
            .saturating_sub(reserved);
        if bytes > repository_remaining {
            return Err(Error::RepositoryQuota);
        }

        self.require_disk_space(state.bytes, bytes)?;

        state.bytes += bytes;
        *state
            .by_repository
            .entry(repository.to_owned())
            .or_default() += bytes;

        Ok(())
    }

    /// Reports the remaining disk space available to placement after local reservations.
    pub fn placement_headroom(&self) -> Result<u64> {
        let state = self.0.reservations.lock();
        let available = self.filesystem_available_bytes()?;

        Ok(available
            .saturating_sub(self.0.limits.disk_headroom_bytes)
            .saturating_sub(state.bytes)
            .min(self.0.limits.repository_bytes))
    }

    /// Measures the filesystem shared by verified blobs and staged writes.
    fn filesystem_available_bytes(&self) -> Result<u64> {
        let space = rustix::fs::statvfs(&self.0.staging).map_err(io::Error::from)?;
        Ok(space.f_bavail.saturating_mul(space.f_frsize))
    }

    /// Preserves filesystem headroom for both new uploads and temporary repair files.
    pub(super) fn require_disk_space(&self, reserved: u64, bytes: u64) -> Result<()> {
        let minimum = self.0.limits.disk_headroom_bytes;
        let available = self.filesystem_available_bytes()?;
        if available < minimum {
            return Err(Error::DiskHeadroom);
        }

        let remaining = (available - minimum).saturating_sub(reserved);
        if bytes > remaining {
            return Err(Error::DiskHeadroom);
        }

        Ok(())
    }

    /// Loads the durable session only for its owning repository.
    fn upload(&self, repository: &str, id: UploadId) -> Result<Upload> {
        validate_repository(repository)?;
        let upload = self.load_upload(id)?.ok_or(Error::UploadUnknown)?;
        if upload.repository != repository {
            return Err(Error::UploadUnknown);
        }
        if upload.expired_at(crate::grants::now()) {
            return Err(Error::UploadUnknown);
        }

        Ok(upload)
    }

    /// Reads the session record for both a client operation and the expiry check.
    fn load_upload(&self, id: UploadId) -> Result<Option<Upload>> {
        let read = self.0.database.begin_read()?;
        let uploads = read.open_table(UPLOADS)?;
        let Some(value) = uploads.get(id.as_bytes())? else {
            return Ok(None);
        };

        Ok(Some(serde_json::from_slice(value.value())?))
    }

    /// Returns the session's quota before unlinking its temporary file, which restart can clean up.
    fn release_upload(&self, id: UploadId, upload: &Upload) -> Result<()> {
        let expiry = upload.expiry().ok_or(Error::Finalizing)?;
        let write = self.0.database.begin_write()?;
        write.open_table(UPLOADS)?.remove(id.as_bytes())?;
        write
            .open_table(UPLOADS_BY_EXPIRY)?
            .remove((expiry, id.as_bytes()))?;
        change_repository_bytes(&write, &upload.repository, upload.offset, u64::checked_sub)?;
        write.commit()?;

        remove_if_present(&self.staging_path(id))?;
        sync_directory(&self.0.staging)?;

        Ok(())
    }

    /// Uses a generated ID as the staging filename so repository names never enter file paths.
    fn staging_path(&self, id: UploadId) -> PathBuf {
        self.0.staging.join(id.to_string())
    }

    /// Removes bytes written past the durable offset and rejects loss of acknowledged bytes.
    fn staging_file(&self, id: UploadId, offset: u64) -> Result<File> {
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.staging_path(id))?;
        match file.metadata()?.len().cmp(&offset) {
            std::cmp::Ordering::Greater => {
                file.set_len(offset)?;
                file.sync_all()?;
            }
            std::cmp::Ordering::Less => {
                return Err(Error::State("staging file lost acknowledged bytes"));
            }
            std::cmp::Ordering::Equal => {}
        }
        file.seek(SeekFrom::Start(offset))?;

        Ok(file)
    }
}

/// Checks the tag under the same transaction that installs the manifest.
fn tag_is_already_bound(
    write: &redb::WriteTransaction,
    upload: &Upload,
    publication: &Publication,
) -> Result<bool> {
    let Some(tag) = publication
        .manifest
        .as_ref()
        .and_then(|manifest| manifest.tag.as_deref())
    else {
        return Ok(false);
    };
    let tags = write.open_table(TAGS)?;
    let existing = tags.get((upload.repository.as_str(), tag))?;

    Ok(existing.is_some_and(|digest| digest.value() != publication.digest))
}

impl Upload {
    /// Schedules an unused session for cleanup while leaving verified publications to recovery.
    fn expiry(&self) -> Option<u64> {
        self.pending
            .is_none()
            .then(|| self.last_activity.saturating_add(UPLOAD_LIFETIME_SECS))
    }

    /// Applies the same inactivity cutoff to client requests and background cleanup.
    fn expired_at(&self, cutoff: u64) -> bool {
        self.expiry().is_some_and(|expiry| expiry <= cutoff)
    }

    /// Records a finalization intent only after checking the entire staging file.
    fn verify_blob(&mut self, file: &mut File, expected: Digest) -> Result<()> {
        if file_digest(file)? != expected {
            return Err(Error::DigestMismatch);
        }

        self.pending = Some(Publication {
            digest: expected.0,
            manifest: None,
        });

        Ok(())
    }
}

impl Reservation<'_> {
    /// Admits another buffer of a chunked HTTP body before writing it to disk.
    fn grow(&mut self, bytes: u64) -> Result<()> {
        self.store.reserve_bytes(self.repository, bytes)?;
        self.bytes += bytes;

        Ok(())
    }
}

impl Drop for UploadClaim<'_> {
    /// Unblocks retries after the previous request has stopped writing to the staging file.
    fn drop(&mut self) {
        self.store.0.active_uploads.lock().remove(&self.id);
    }
}

impl Drop for Reservation<'_> {
    /// Releases in-memory space once bytes are durable or the request has failed.
    fn drop(&mut self) {
        let mut state = self.store.0.reservations.lock();
        state.bytes -= self.bytes;
        if let Some(reserved) = state.by_repository.get_mut(self.repository) {
            *reserved -= self.bytes;
            if *reserved == 0 {
                state.by_repository.remove(self.repository);
            }
        }
    }
}

/// Saves the retry receipt with the completion and removes a bounded batch of expired receipts.
fn save_completion(write: &WriteTransaction, id: UploadId, key: (&str, [u8; 32])) -> Result<()> {
    let now = crate::grants::now();
    let expiry = now.saturating_add(UPLOAD_LIFETIME_SECS);
    let mut completions = write.open_table(COMPLETED_UPLOADS)?;
    let mut by_expiry = write.open_table(COMPLETIONS_BY_EXPIRY)?;
    let mut expired = Vec::new();
    for entry in by_expiry.range(..=(now, &[u8::MAX; 16]))?.take(16) {
        let (key, _) = entry?;
        let (expiry, id) = key.value();
        expired.push((expiry, *id));
    }

    for (expiry, id) in expired {
        by_expiry.remove((expiry, &id))?;
        completions.remove(&id)?;
    }
    completions.insert(id.as_bytes(), (key.0, key.1, expiry))?;
    by_expiry.insert((expiry, id.as_bytes()), ())?;

    Ok(())
}

/// Updates the upload together with its repository's durable quota in the caller's transaction.
fn save_upload(
    write: &WriteTransaction,
    id: UploadId,
    upload: &Upload,
    previous_expiry: Option<u64>,
) -> Result<()> {
    let data = serde_json::to_vec(upload)?;
    write
        .open_table(UPLOADS)?
        .insert(id.as_bytes(), data.as_slice())?;
    if let Some(pending) = &upload.pending {
        let key = (upload.repository.as_str(), pending.digest);
        write
            .open_table(PENDING_PUBLICATIONS)?
            .insert(id.as_bytes(), key)?;
    }
    let expiry = upload.expiry();
    if expiry != previous_expiry {
        let mut index = write.open_table(UPLOADS_BY_EXPIRY)?;
        if let Some(previous) = previous_expiry {
            index.remove((previous, id.as_bytes()))?;
        }
        if let Some(expiry) = expiry {
            index.insert((expiry, id.as_bytes()), ())?;
        }
    }

    Ok(())
}

/// Tracks staged and published logical bytes without scanning a repository's membership.
pub(crate) fn change_repository_bytes(
    write: &WriteTransaction,
    repository: &str,
    bytes: u64,
    change: fn(u64, u64) -> Option<u64>,
) -> Result<()> {
    let mut table = write.open_table(REPOSITORY_BYTES)?;
    let current = table.get(repository)?.map_or(0, |entry| entry.value());
    let total = change(current, bytes).ok_or(Error::State("repository byte counter overflow"))?;
    if total > 0 {
        table.insert(repository, total)?;
    } else {
        table.remove(repository)?;
    }

    Ok(())
}

/// Updates the graph atomically with manifest membership so an early subject link survives restart.
fn index_manifest(
    write: &WriteTransaction,
    key: (&str, [u8; 32]),
    publication: &ManifestPublication,
    metadata: &ManifestMetadata,
) -> Result<()> {
    let data = serde_json::to_vec(metadata)?;
    let mut manifests = write.open_table(MANIFESTS)?;
    let new = manifests.insert(key, data.as_slice())?.is_none();
    drop(manifests);
    record_manifest(write, key, metadata, new)?;
    if let Some(subject) = &metadata.subject {
        let digest = subject.digest.parse::<Digest>()?;
        write
            .open_table(REFERRERS)?
            .insert((key.0, digest.0, key.1), ())?;
    }
    if let Some(tag) = &publication.tag {
        write
            .open_table(TAGS)?
            .insert((key.0, tag.as_str()), key.1)?;
        write
            .open_table(TAG_ORDER)?
            .insert((key.0, tag.to_ascii_lowercase().as_str(), tag.as_str()), ())?;
    }

    Ok(())
}

/// Streams a part with a fixed buffer and syncs bytes before the offset can advance.
fn write_part(
    file: &mut File,
    length: Option<u64>,
    mut read: impl FnMut(&mut [u8]) -> io::Result<usize>,
    mut reserve: impl FnMut(u64) -> Result<()>,
) -> Result<u64> {
    let mut buffer = [0; BUFFER_BYTES];
    let mut written = 0;
    loop {
        let limit = match length {
            Some(length) => (length - written).clamp(1, BUFFER_BYTES as u64) as usize,
            None => BUFFER_BYTES,
        };
        let count = read(&mut buffer[..limit])?;
        if count == 0 {
            break;
        }

        let count_bytes = count as u64;
        let next = written
            .checked_add(count_bytes)
            .ok_or(Error::RepositoryQuota)?;
        if let Some(length) = length {
            if next > length {
                return Err(Error::SizeMismatch);
            }
        } else {
            reserve(count_bytes)?;
        }

        file.write_all(&buffer[..count])?;
        written = next;
    }
    if length.is_some_and(|length| length != written) {
        return Err(Error::SizeMismatch);
    }

    file.sync_all()?;

    Ok(written)
}

/// Allows a resumed publication to reuse a file that was already moved or deduplicated.
pub(super) fn remove_if_present(path: &std::path::Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

#[cfg(test)]
mod tests;
