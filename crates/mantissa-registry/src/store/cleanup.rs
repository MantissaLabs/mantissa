use std::io;
use std::time::{SystemTime, UNIX_EPOCH};

use redb::{ReadableDatabase, ReadableTable, TableDefinition, TableHandle, WriteTransaction};

use super::{ContentStore, DigestKey, MANIFESTS, MEMBERS, sync_directory};
use crate::upload::{change_repository_bytes, remove_if_present};
use crate::{Digest, Error, ManifestMetadata, Result};

const BLOB_GRACE_SECS: u64 = 24 * 60 * 60;
const BUSY_RETRY_SECS: u64 = 60;
const COPY_WINDOW_SECS: u64 = 60 * 60;
const NO_DEADLINE: u64 = 0;

const BLOB_OWNERS: TableDefinition<(DigestKey, &str), u64> = TableDefinition::new("blob_owners");
const BLOB_DEADLINES: TableDefinition<(u64, &str, DigestKey), ()> =
    TableDefinition::new("blob_deadlines");
pub(super) const MANIFEST_REFERENCES: TableDefinition<(&str, DigestKey), u64> =
    TableDefinition::new("manifest_references");
pub(crate) const PENDING_PUBLICATIONS: TableDefinition<&[u8; 16], (&str, DigestKey)> =
    TableDefinition::new("pending_publications");

struct ExpiringBlob {
    repository: String,
    digest: Digest,
    deadline: u64,
}

impl ContentStore {
    /// Gives a replica time to publish its manifest after it has confirmed a child is present.
    pub fn reserve_blob_for_replication(&self, repository: &str, digest: Digest) -> Result<()> {
        crate::validate_repository(repository)?;
        let key = (digest.0, repository);
        let now = crate::grants::now();
        let minimum_deadline = now.saturating_add(COPY_WINDOW_SECS);
        let deadline = {
            let read = self.0.database.begin_read()?;
            let owners = read.open_table(BLOB_OWNERS)?;
            owners.get(key)?.map_or(NO_DEADLINE, |entry| entry.value())
        };
        if deadline == NO_DEADLINE || deadline >= minimum_deadline {
            return Ok(());
        }

        let write = self.0.database.begin_write()?;
        let current = write
            .open_table(BLOB_OWNERS)?
            .get(key)?
            .map_or(NO_DEADLINE, |entry| entry.value());
        if current == NO_DEADLINE || current >= minimum_deadline {
            return Ok(());
        }

        record_blob_upload(&write, (repository, digest.0))?;
        write.commit()?;

        Ok(())
    }

    /// Reclaims a bounded batch of completed blobs after their publication grace period.
    pub fn expire_unreferenced_blobs(&self, now: SystemTime, limit: usize) -> Result<()> {
        let now = now
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?
            .as_secs();
        let expired = {
            let read = self.0.database.begin_read()?;
            let deadlines = read.open_table(BLOB_DEADLINES)?;
            let end = (now, "\u{10ffff}", [u8::MAX; 32]);
            let mut expired = Vec::new();
            for entry in deadlines.range(..=end)?.take(limit) {
                let (key, _) = entry?;
                let (deadline, repository, digest) = key.value();
                expired.push(ExpiringBlob {
                    repository: repository.to_owned(),
                    digest: Digest(digest),
                    deadline,
                });
            }

            expired
        };

        for blob in expired {
            self.expire_blob(&blob, now)?;
        }

        Ok(())
    }

    /// Drops expired membership before unlinking bytes so a crash cannot leave a broken link.
    fn expire_blob(&self, blob: &ExpiringBlob, now: u64) -> Result<()> {
        let _manifest_writes = self.0.manifest_writes.write();
        let readers = self.0.readers.lock();
        let write = self.0.database.begin_write()?;
        let key = (blob.repository.as_str(), blob.digest.0);
        let deadline_key = (blob.deadline, key.0, key.1);
        if write
            .open_table(BLOB_DEADLINES)?
            .get(deadline_key)?
            .is_none()
        {
            return Ok(());
        }

        let current = write
            .open_table(BLOB_OWNERS)?
            .get((key.1, key.0))?
            .map(|entry| entry.value());
        if let Some(deadline) = current {
            if deadline != blob.deadline {
                write.open_table(BLOB_DEADLINES)?.remove(deadline_key)?;
                write.commit()?;
                return Ok(());
            }
            if manifest_uses_blob(&write, key)? {
                set_blob_deadline(&write, key, NO_DEADLINE)?;
                write.commit()?;
                return Ok(());
            }

            if readers.contains_key(&blob.digest) || pending_publication(&write, key)? {
                set_blob_deadline(&write, key, now.saturating_add(BUSY_RETRY_SECS))?;
                write.commit()?;
                return Ok(());
            }

            let size = write
                .open_table(MEMBERS)?
                .remove(key)?
                .map(|entry| entry.value())
                .ok_or(Error::State("blob expiry has no repository link"))?;
            write.open_table(BLOB_OWNERS)?.remove((key.1, key.0))?;
            change_repository_bytes(&write, key.0, size, u64::checked_sub)?;
        }
        write.commit()?;

        self.remove_unowned_file(blob, now, readers.contains_key(&blob.digest))
    }

    /// Rechecks shared ownership under a write transaction and keeps failed unlinks on the queue.
    fn remove_unowned_file(&self, blob: &ExpiringBlob, now: u64, reading: bool) -> Result<()> {
        let write = self.0.database.begin_write()?;
        let key = (blob.repository.as_str(), blob.digest.0);
        let mut deadlines = write.open_table(BLOB_DEADLINES)?;
        let deadline_key = (blob.deadline, key.0, key.1);
        if deadlines.get(deadline_key)?.is_none() {
            return Ok(());
        }

        let owners = write.open_table(BLOB_OWNERS)?;
        let owned = owners
            .range((key.1, "")..=(key.1, "\u{10ffff}"))?
            .next()
            .transpose()?
            .is_some();
        if !owned {
            if reading || pending_publication(&write, key)? {
                deadlines.insert((now.saturating_add(BUSY_RETRY_SECS), key.0, key.1), ())?;
            } else {
                remove_if_present(&self.blob_path(blob.digest))?;
                sync_directory(&self.0.blobs)?;
            }
        }
        deadlines.remove(deadline_key)?;
        drop(deadlines);
        drop(owners);
        write.commit()?;

        Ok(())
    }
}

/// Gives an upload a full grace period even when its file was already stored by another push.
pub(crate) fn record_blob_upload(write: &WriteTransaction, key: (&str, DigestKey)) -> Result<()> {
    let deadline = if manifest_uses_blob(write, key)? {
        NO_DEADLINE
    } else {
        crate::grants::now().saturating_add(BLOB_GRACE_SECS)
    };

    set_blob_deadline(write, key, deadline)
}

/// Records the manifest itself and the content it can keep alive in this repository.
pub(crate) fn record_manifest(
    write: &WriteTransaction,
    key: (&str, DigestKey),
    metadata: &ManifestMetadata,
    new: bool,
) -> Result<()> {
    set_blob_deadline(write, key, NO_DEADLINE)?;
    if new {
        change_manifest_references(write, key.0, metadata, u64::checked_add)?;
    }

    Ok(())
}

/// Keeps the ownership index current when the local API explicitly removes a digest.
pub(super) fn forget_blob_owner(write: &WriteTransaction, key: (&str, DigestKey)) -> Result<()> {
    if let Some(deadline) = write.open_table(BLOB_OWNERS)?.remove((key.1, key.0))? {
        write
            .open_table(BLOB_DEADLINES)?
            .remove((deadline.value(), key.0, key.1))?;
    }

    Ok(())
}

/// Keeps a removed repository link on the file cleanup queue across a restart.
pub(super) fn queue_unowned_blob(write: &WriteTransaction, key: (&str, DigestKey)) -> Result<()> {
    forget_blob_owner(write, key)?;
    write
        .open_table(BLOB_DEADLINES)?
        .insert((crate::grants::now(), key.0, key.1), ())?;

    Ok(())
}

/// Restarts the grace period for children that lost their last manifest reference.
pub(super) fn expire_detached_children(
    write: &WriteTransaction,
    repository: &str,
    metadata: &ManifestMetadata,
) -> Result<()> {
    let members = write.open_table(MEMBERS)?;
    for child in metadata.descriptors() {
        let digest = child.digest.parse::<Digest>()?;
        let key = (repository, digest.0);
        if members.get(key)?.is_some() && !manifest_uses_blob(write, key)? {
            record_blob_upload(write, key)?;
        }
    }

    Ok(())
}

/// Finds any earlier publication that can still need this repository or its shared file.
fn pending_publication(write: &WriteTransaction, key: (&str, DigestKey)) -> Result<bool> {
    let pending = write.open_table(PENDING_PUBLICATIONS)?;
    for entry in pending.iter()? {
        let (_, publication) = entry?;
        let (repository, digest) = publication.value();
        if repository == key.0 || digest == key.1 {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Protects publishes by digest, layers and configs, child manifests, and attachment subjects.
fn manifest_uses_blob(write: &WriteTransaction, key: (&str, DigestKey)) -> Result<bool> {
    if write.open_table(MANIFESTS)?.get(key)?.is_some() {
        return Ok(true);
    }

    Ok(write.open_table(MANIFEST_REFERENCES)?.get(key)?.is_some())
}

/// Replaces a repository link's deadline and its position in the cleanup queue together.
fn set_blob_deadline(
    write: &WriteTransaction,
    key: (&str, DigestKey),
    deadline: u64,
) -> Result<()> {
    let mut owners = write.open_table(BLOB_OWNERS)?;
    let previous = owners
        .insert((key.1, key.0), deadline)?
        .map(|entry| entry.value());
    let mut deadlines = write.open_table(BLOB_DEADLINES)?;
    if let Some(previous) = previous.filter(|&value| value != NO_DEADLINE) {
        deadlines.remove((previous, key.0, key.1))?;
    }
    if deadline != NO_DEADLINE {
        deadlines.insert((deadline, key.0, key.1), ())?;
    }

    Ok(())
}

/// Updates the reverse manifest graph in the same transaction as a manifest link.
pub(super) fn change_manifest_references(
    write: &WriteTransaction,
    repository: &str,
    metadata: &ManifestMetadata,
    change: fn(u64, u64) -> Option<u64>,
) -> Result<()> {
    let mut references = write.open_table(MANIFEST_REFERENCES)?;
    for child in metadata.descriptors() {
        let digest = child.digest.parse::<Digest>()?;
        let key = (repository, digest.0);
        let count = references.get(key)?.map_or(0, |entry| entry.value());
        let count = change(count, 1).ok_or(Error::State("manifest reference count overflow"))?;
        if count == 0 {
            references.remove(key)?;
        } else {
            references.insert(key, count)?;
        }
    }

    Ok(())
}

/// Builds ownership and graph indexes once for stores created before blob cleanup.
pub(super) fn open_cleanup_indexes(write: &WriteTransaction) -> Result<()> {
    let initialized = write
        .list_tables()?
        .any(|table| table.name() == BLOB_OWNERS.name());
    write.open_table(BLOB_OWNERS)?;
    write.open_table(BLOB_DEADLINES)?;
    write.open_table(MANIFEST_REFERENCES)?;
    write.open_table(PENDING_PUBLICATIONS)?;
    if initialized {
        return Ok(());
    }

    let manifests = write.open_table(MANIFESTS)?;
    for entry in manifests.iter()? {
        let (key, value) = entry?;
        let metadata = serde_json::from_slice(value.value())?;
        change_manifest_references(write, key.value().0, &metadata, u64::checked_add)?;
    }
    drop(manifests);

    let members = write.open_table(MEMBERS)?;
    for entry in members.iter()? {
        let (key, _) = entry?;
        record_blob_upload(write, key.value())?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::{Limits, ManifestReference};

    /// Restarts after deletion removed the repository link while an open reader protected the file.
    #[tokio::test]
    async fn deleted_manifest_file_is_reclaimed_after_restart() -> Result<()> {
        const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

        let directory = tempfile::tempdir()?;
        let store = ContentStore::open(directory.path(), Limits::default())?;
        let repository = "examples/retired";
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE,
            "manifests": [],
        }))?;
        let digest = store.put_manifest(
            repository,
            ManifestReference::Tag("v1"),
            MEDIA_TYPE,
            &manifest,
        )?;
        let path = store.blob_path(digest);
        let reader = store
            .open_blob(repository, digest)?
            .expect("open the manifest before cleanup");

        store.reclaim_deleted_digest(repository, digest)?;
        store.expire_unreferenced_blobs(SystemTime::now(), 16)?;

        assert!(
            store.open_blob(repository, digest)?.is_none(),
            "new readers cannot open the unlinked digest"
        );
        assert!(
            path.is_file(),
            "the file must stay until the open reader finishes"
        );
        drop(reader);
        drop(store);

        let store = ContentStore::open(directory.path(), Limits::default())?;
        store.expire_unreferenced_blobs(SystemTime::now() + Duration::from_mins(2), 16)?;

        assert!(
            !path.exists(),
            "the reopened store must finish file cleanup"
        );

        Ok(())
    }

    /// Restarts after the membership commit and verifies that the queued file is still reclaimed.
    #[tokio::test]
    async fn completed_blob_cleanup_resumes_after_removing_membership()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let limits = Limits::default();
        let store = ContentStore::open(directory.path(), limits)?;
        let repository = "examples/abandoned";
        let content = b"bytes awaiting file removal";
        let size = content.len() as u64;
        let digest = Digest::of(content);
        let upload = store.begin_upload(repository)?;
        store
            .append_upload(repository, upload, 0, size, &content[..])
            .await?;
        store.finish_upload(repository, upload, size, digest)?;

        let write = store.0.database.begin_write()?;
        write.open_table(MEMBERS)?.remove((repository, digest.0))?;
        write
            .open_table(BLOB_OWNERS)?
            .remove((digest.0, repository))?;
        change_repository_bytes(&write, repository, size, u64::checked_sub)?;
        write.commit()?;
        let path = store.blob_path(digest);
        assert!(path.is_file(), "the file unlink was interrupted");
        drop(store);

        let store = ContentStore::open(directory.path(), limits)?;
        let cutoff = SystemTime::now() + Duration::from_hours(25);
        store.expire_unreferenced_blobs(cutoff, 16)?;

        assert!(
            !path.exists(),
            "the saved deadline retries the interrupted cleanup"
        );

        Ok(())
    }
}
