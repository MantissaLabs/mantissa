use std::ops::Bound::{Excluded, Included};

use redb::{ReadableDatabase, ReadableTable, ReadableTableMetadata, WriteTransaction};

use super::cleanup::{
    MANIFEST_REFERENCES, change_manifest_references, expire_detached_children, queue_unowned_blob,
    record_blob_upload,
};
use super::{ContentStore, MANIFESTS, MEMBERS, REFERRERS, REPOSITORY_BYTES, TAG_ORDER, TAGS};
use crate::manifest::validate_repository;
use crate::upload::change_repository_bytes;
use crate::{Digest, Error, ManifestMetadata, ManifestReference, Result};

impl ContentStore {
    /// Shares an existing blob with another repository and charges its independent quota.
    pub(crate) fn mount_blob(&self, source: &str, target: &str, digest: Digest) -> Result<bool> {
        validate_repository(source)?;
        validate_repository(target)?;

        let reservations = self.0.reservations.lock();
        let write = self.0.database.begin_write()?;
        let mut members = write.open_table(MEMBERS)?;
        let Some(size) = members.get((source, digest.0))?.map(|entry| entry.value()) else {
            return Ok(false);
        };
        if members.get((target, digest.0))?.is_some() {
            drop(members);
            record_blob_upload(&write, (target, digest.0))?;
            write.commit()?;
            return Ok(true);
        }

        let file = self.blob_path(digest).metadata()?;
        if file.len() != size {
            return Err(Error::State(
                "mounted blob length differs from repository metadata",
            ));
        }

        let bytes = write
            .open_table(REPOSITORY_BYTES)?
            .get(target)?
            .map_or(0, |entry| entry.value());
        let reserved = reservations.by_repository.get(target).copied().unwrap_or(0);
        let remaining = self.0.limits.repository_bytes.saturating_sub(bytes);
        if size > remaining.saturating_sub(reserved) {
            return Err(Error::RepositoryQuota);
        }

        members.insert((target, digest.0), size)?;
        drop(members);
        record_blob_upload(&write, (target, digest.0))?;
        change_repository_bytes(&write, target, size, u64::checked_add)?;
        write.commit()?;

        Ok(true)
    }

    /// Finds the next tag page in OCI lexical order while retaining only one page in memory.
    pub fn tags(
        &self,
        repository: &str,
        last: Option<&str>,
        limit: usize,
    ) -> Result<Option<Vec<String>>> {
        self.visible_tags(repository, last, limit, |_| Ok(true))
    }

    /// Counts only visible names toward the requested page so deleted tags cannot hide later names.
    pub(crate) fn visible_tags(
        &self,
        repository: &str,
        last: Option<&str>,
        limit: usize,
        visible: impl Fn(&str) -> Result<bool>,
    ) -> Result<Option<Vec<String>>> {
        validate_repository(repository)?;
        if let Some(last) = last {
            ManifestReference::Tag(last).validate()?;
        }

        let read = self.0.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let membership = (repository, [0; 32])..=(repository, [u8::MAX; 32]);
        if members.range(membership)?.next().transpose()?.is_none() {
            return Ok(None);
        }

        let tags = read.open_table(TAG_ORDER)?;
        let folded = last.map(str::to_ascii_lowercase);
        let start = match last.zip(folded.as_deref()) {
            Some((tag, folded)) => Excluded((repository, folded, tag)),
            None => Included((repository, "", "")),
        };
        let end = Excluded((repository, "\u{10ffff}", ""));
        let mut page = Vec::new();
        for entry in tags.range((start, end))? {
            if page.len() == limit {
                break;
            }
            let (key, _) = entry?;
            let (_, _, tag) = key.value();
            if visible(tag)? {
                page.push(tag.to_owned());
            }
        }

        Ok(Some(page))
    }

    /// Unlinks a name without dropping the manifest or its referrers.
    pub(crate) fn delete_tag(&self, repository: &str, tag: &str) -> Result<bool> {
        validate_repository(repository)?;
        ManifestReference::Tag(tag).validate()?;

        let write = self.0.database.begin_write()?;
        let removed = write.open_table(TAGS)?.remove((repository, tag))?.is_some();
        write.open_table(TAG_ORDER)?.remove((
            repository,
            tag.to_ascii_lowercase().as_str(),
            tag,
        ))?;
        write.commit()?;

        Ok(removed)
    }

    /// Removes repository access in one transaction. Shared files remain available
    /// to other repositories and to readers that already have them open.
    pub(crate) fn delete_digest(
        &self,
        repository: &str,
        digest: Digest,
        manifest_only: bool,
    ) -> Result<bool> {
        validate_repository(repository)?;

        let write = self.0.database.begin_write()?;
        let removed = self.remove_digest(&write, repository, digest, manifest_only)?;
        if removed {
            write.commit()?;
        }

        Ok(removed)
    }

    /// Checks local parent manifests and attachments before a cluster deletion is recorded.
    pub fn has_manifest_references(&self, repository: &str, digest: Digest) -> Result<bool> {
        let read = self.0.database.begin_read()?;
        let references = read.open_table(MANIFEST_REFERENCES)?;

        Ok(references.get((repository, digest.0))?.is_some())
    }

    /// Replays a confirmed deletion without dropping a link that a local manifest still needs.
    pub fn reclaim_deleted_digest(&self, repository: &str, digest: Digest) -> Result<()> {
        validate_repository(repository)?;

        let _manifest_writes = self.0.manifest_writes.write();
        let write = self.0.database.begin_write()?;
        if write
            .open_table(MANIFEST_REFERENCES)?
            .get((repository, digest.0))?
            .is_some()
        {
            return Ok(());
        }

        if self.remove_digest(&write, repository, digest, false)? {
            write.commit()?;
        }

        Ok(())
    }

    /// Removes repository links and durably queues the file for cleanup after readers finish.
    fn remove_digest(
        &self,
        write: &WriteTransaction,
        repository: &str,
        digest: Digest,
        manifest_only: bool,
    ) -> Result<bool> {
        let key = (repository, digest.0);
        let mut manifests = write.open_table(MANIFESTS)?;
        let metadata = manifests
            .remove(key)?
            .map(|entry| serde_json::from_slice::<ManifestMetadata>(entry.value()))
            .transpose()?;
        if manifest_only && metadata.is_none() {
            return Ok(false);
        }

        let Some(size) = write
            .open_table(MEMBERS)?
            .remove(key)?
            .map(|entry| entry.value())
        else {
            return Ok(false);
        };
        drop(manifests);

        if let Some(metadata) = metadata {
            change_manifest_references(write, repository, &metadata, u64::checked_sub)?;
            expire_detached_children(write, repository, &metadata)?;
            self.unlink_manifest(write, repository, digest, metadata)?;
        }
        queue_unowned_blob(write, key)?;
        change_repository_bytes(write, repository, size, u64::checked_sub)?;

        Ok(true)
    }

    /// Removes names and the outgoing referrer link with the deleted manifest's membership.
    fn unlink_manifest(
        &self,
        write: &redb::WriteTransaction,
        repository: &str,
        digest: Digest,
        metadata: ManifestMetadata,
    ) -> Result<()> {
        let mut tags = write.open_table(TAGS)?;
        let mut names = Vec::new();
        for entry in tags.range((repository, "")..(repository, "\u{10ffff}"))? {
            let (key, target) = entry?;
            if target.value() == digest.0 {
                names.push(key.value().1.to_owned());
            }
        }
        let mut order = write.open_table(TAG_ORDER)?;
        for tag in names {
            tags.remove((repository, tag.as_str()))?;
            order.remove((repository, tag.to_ascii_lowercase().as_str(), tag.as_str()))?;
        }

        if let Some(subject) = metadata.subject {
            let subject = subject.digest.parse::<Digest>()?;
            write
                .open_table(REFERRERS)?
                .remove((repository, subject.0, digest.0))?;
        }

        Ok(())
    }

    /// Checks the manifest's children in the publication repository. Its subject can arrive later.
    pub(crate) fn verify_manifest_children(
        &self,
        repository: &str,
        metadata: &ManifestMetadata,
    ) -> Result<()> {
        let read = self.0.database.begin_read()?;
        let members = read.open_table(MEMBERS)?;
        let manifests = read.open_table(MANIFESTS)?;

        for descriptor in metadata.config.iter().chain(&metadata.layers) {
            let digest = descriptor.digest.parse::<Digest>()?;
            let size = members
                .get((repository, digest.0))?
                .map(|value| value.value());
            if size != Some(descriptor.size) {
                return Err(Error::ManifestBlobUnknown);
            }
        }

        for descriptor in &metadata.manifests {
            let digest = descriptor.digest.parse::<Digest>()?;
            let key = (repository, digest.0);
            let size = members.get(key)?.map(|value| value.value());
            if size != Some(descriptor.size) || manifests.get(key)?.is_none() {
                return Err(Error::ManifestBlobUnknown);
            }
        }

        Ok(())
    }
}

/// Builds the listing order from durable tag names when a store first opens the index.
pub(super) fn open_tag_index(write: &WriteTransaction) -> Result<()> {
    let tags = write.open_table(TAGS)?;
    let mut order = write.open_table(TAG_ORDER)?;
    if !order.is_empty()? {
        return Ok(());
    }

    for entry in tags.iter()? {
        let (key, _) = entry?;
        let (repository, tag) = key.value();
        order.insert((repository, tag.to_ascii_lowercase().as_str(), tag), ())?;
    }

    Ok(())
}
