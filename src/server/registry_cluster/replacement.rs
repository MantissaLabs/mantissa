use std::collections::BTreeSet;

use axum::body::Body;
use http::Method;
use mantissa_health::Status as HealthStatus;
use mantissa_registry::{Digest, Error, Result};
use uuid::Uuid;

use super::transport::{PeerOperation, ReplicaPlacement};
use super::{RegistryCluster, RetiredImage, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{
    HolderReplacement, PublicationState, RepositoryPlacement,
};

const INVENTORY_PAGE: usize = 128;
const MAX_REPLAY_ITEMS: usize = 16;
const MAX_REPLAY_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Eq, Ord, PartialEq, PartialOrd)]
enum InventoryItem {
    Deletion(Digest, bool),
    Blob(Digest),
    Manifest(Digest),
    RetiringManifest(Digest),
    Tag(String, Digest),
}

impl RegistryCluster {
    /// Stops the old writer at a surviving holder that every successful old write needs.
    pub(super) fn require_writable(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        let replacements = self
            .state
            .catalog
            .replacements(view, repository, placement.revision)
            .map_err(catalog_error)?;
        if !replacements.is_empty() {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Accepts in-place replica writes and replacement copies under their respective placements.
    pub(super) fn authorize_replica(
        &self,
        view: ClusterViewId,
        source: Uuid,
        repository: &str,
        target: &ReplicaPlacement,
    ) -> Result<()> {
        match target {
            ReplicaPlacement::Current(placement) => {
                self.authorize_copy(view, source, repository, placement)
            }
            ReplicaPlacement::Replacement(replacement) => {
                self.authorize_replacement(view, source, repository, replacement)
            }
            ReplicaPlacement::Split {
                operation,
                target,
                placement,
            } => {
                self.authorize_split_copy(view, source, repository, *operation, *target, placement)
            }
            ReplicaPlacement::Restore(placement) => {
                self.authorize_restore_copy(view, source, repository, placement)
            }
        }
    }

    /// Allows staged copies only from the surviving holder named in a valid replacement.
    pub(super) fn authorize_replacement(
        &self,
        view: ClusterViewId,
        source: Uuid,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        mantissa_registry::validate_repository(repository)?;
        self.require_view(view)?;
        replacement.validate().map_err(catalog_error)?;
        if source != replacement.next.owner {
            return Err(Error::Denied);
        }
        if !replacement.next.holders.contains(&self.state.node) {
            return Err(Error::Denied);
        }
        let current = self.local_placement(view, repository)?;
        if current.is_some_and(|placement| {
            placement != replacement.previous && placement != replacement.next
        }) {
            return Err(Error::Unavailable);
        }

        let plans = self
            .state
            .catalog
            .replacements(view, repository, replacement.previous.revision)
            .map_err(catalog_error)?;
        if plans.len() > 1 {
            return Err(Error::Unavailable);
        }
        if plans
            .keys()
            .next()
            .is_some_and(|recorded| recorded != replacement)
        {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Resumes a durable plan or starts one for an unavailable or draining holder.
    pub(super) async fn replace_unavailable_holders(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<bool> {
        if let Some(replacement) = self.unfinished_replacement(view, repository, placement)? {
            if replacement.next.owner == self.state.node {
                self.finish_holder_replacement(view, repository, &replacement)
                    .await?;
            }

            return Ok(true);
        }

        let Some(replacement) = self.plan_replacement(view, repository, placement)? else {
            return Ok(false);
        };
        self.finish_holder_replacement(view, repository, &replacement)
            .await?;

        Ok(true)
    }

    /// Resumes a paused write or finishes activation that the local catalog learned by gossip.
    fn unfinished_replacement(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<Option<HolderReplacement>> {
        if let Some((replacement, _)) = self.replacement_at(view, repository, placement.revision)? {
            return Ok(Some(replacement));
        }
        let Some(previous_revision) = placement.revision.checked_sub(1) else {
            return Ok(None);
        };
        let Some((replacement, false)) =
            self.replacement_at(view, repository, previous_revision)?
        else {
            return Ok(None);
        };

        Ok((replacement.next == *placement).then_some(replacement))
    }

    /// Uses only agreed replacement records so intersecting recovery attempts cannot overwrite one another.
    fn replacement_at(
        &self,
        view: ClusterViewId,
        repository: &str,
        revision: u64,
    ) -> Result<Option<(HolderReplacement, bool)>> {
        let replacements = self
            .state
            .catalog
            .replacements(view, repository, revision)
            .map_err(catalog_error)?;
        if replacements.len() > 1 {
            return Err(Error::Unavailable);
        }

        Ok(replacements.into_iter().next())
    }

    /// Picks a surviving owner and enough eligible storage nodes to preserve the existing copy count.
    fn plan_replacement(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<Option<HolderReplacement>> {
        let mut retained = BTreeSet::new();
        for holder in &placement.holders {
            if self.state.health.status(*holder) == HealthStatus::Down {
                continue;
            }
            let Ok(member) = self.member(view, *holder) else {
                continue;
            };
            if !member.scheduling.drain_requested {
                retained.insert(*holder);
            }
        }
        if retained == placement.holders {
            return Ok(None);
        }

        let owner = if retained.contains(&placement.owner) {
            Some(placement.owner)
        } else {
            retained.first().copied()
        };
        if owner != Some(self.state.node) {
            return Ok(None);
        }

        let missing = u16::try_from(placement.holders.len() - retained.len())
            .map_err(|_| Error::Unavailable)?;
        let candidates = self.candidates(view)?;
        let spares: Vec<_> = candidates
            .into_iter()
            .filter(|candidate| !placement.holders.contains(&candidate.node))
            .collect();
        let bytes = self.state.store.repository_bytes(repository)?;
        let selected = self
            .state
            .catalog
            .choose_holders(repository, missing, missing, bytes, &spares)
            .map_err(catalog_error)?;
        retained.extend(selected.holders);
        let next = RepositoryPlacement {
            revision: placement
                .revision
                .checked_add(1)
                .ok_or(Error::Unavailable)?,
            required_replicas: placement.required_replicas,
            owner: self.state.node,
            holders: retained,
        };

        Ok(Some(HolderReplacement {
            previous: placement.clone(),
            next,
        }))
    }

    /// Copies the inventory with writes open and replays a small final batch under the write lock.
    async fn finish_holder_replacement(
        &self,
        view: ClusterViewId,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        let replica = ReplicaPlacement::Replacement(replacement.clone());
        let before = self.replacement_inventory(view, repository)?;
        self.verify_replacement_source(view, repository, &replacement.previous, &before)
            .await?;
        for holder in self.other_holders(&replacement.next) {
            for item in &before {
                self.replay_inventory_item(view, repository, &replica, holder, item)
                    .await?;
            }
        }

        let _writer = self
            .writer(repository)
            .try_lock()
            .map_err(|_| Error::Unavailable)?;
        let current = self
            .local_placement(view, repository)?
            .ok_or(Error::Unavailable)?;
        if current != replacement.previous && current != replacement.next {
            return Err(Error::Unavailable);
        }

        let after = self.replacement_inventory(view, repository)?;
        if !before.is_subset(&after) {
            return Err(Error::Unavailable);
        }
        let added: Vec<_> = after
            .difference(&before)
            .take(MAX_REPLAY_ITEMS + 1)
            .collect();
        if !self.can_replay_now(repository, &added)? {
            // The next pass resumes at the target's current inventory with the old writer open.
            return Err(Error::Unavailable);
        }
        for holder in self.other_holders(&replacement.next) {
            for item in &added {
                self.replay_inventory_item(view, repository, &replica, holder, item)
                    .await?;
            }
        }

        self.state
            .catalog
            .pause_placement(view, repository, replacement)
            .await
            .map_err(catalog_error)?;
        self.activate_holders(view, repository, replacement).await
    }

    /// Verifies the surviving inventory once even when several new holders need a copy.
    async fn verify_replacement_source(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        inventory: &BTreeSet<InventoryItem>,
    ) -> Result<()> {
        for item in inventory {
            let InventoryItem::Blob(digest) = item else {
                continue;
            };
            self.require_view(view)?;
            if self.verify_stored_blob(repository, *digest).await? {
                continue;
            }
            if !self
                .restore_from_holders(view, repository, placement, *digest)
                .await
            {
                tracing::warn!(%repository, %digest, "registry holder replacement could not recover damaged content");
                return Err(Error::DigestMismatch);
            }
        }

        Ok(())
    }

    /// Defers large catch-up transfers until the next pass so the write pause stays short.
    fn can_replay_now(&self, repository: &str, added: &[&InventoryItem]) -> Result<bool> {
        if added.len() > MAX_REPLAY_ITEMS {
            return Ok(false);
        }
        let mut bytes = 0u64;
        for item in added {
            if let InventoryItem::Blob(digest) = item {
                let size = self
                    .state
                    .store
                    .blob_size(repository, *digest)?
                    .ok_or(Error::ManifestBlobUnknown)?;
                bytes = bytes.saturating_add(size);
            }
        }

        Ok(bytes <= MAX_REPLAY_BYTES)
    }

    /// Records the verified placement on every new holder before the new owner can finish a push.
    async fn activate_holders(
        &self,
        view: ClusterViewId,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        self.enforce_full_on_holders(view, &replacement.next)
            .await?;
        for holder in self.other_holders(&replacement.next) {
            let operation = PeerOperation::Activate {
                repository: repository.to_owned(),
                replacement: replacement.clone(),
            };
            let response = self
                .route(
                    holder,
                    view,
                    operation,
                    request(Method::PUT, "/", Body::empty())?,
                )
                .await?;
            if !response.status().is_success() {
                return Err(Error::Unavailable);
            }
        }

        self.state
            .catalog
            .replace_placement(view, repository, replacement)
            .await
            .map_err(catalog_error)?;
        self.state
            .catalog
            .finish_replacement(view, repository, replacement)
            .await
            .map_err(catalog_error)
    }

    /// Includes publication and tag changes even when a retry did not create a new local file.
    fn replacement_inventory(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> Result<BTreeSet<InventoryItem>> {
        let catalog = &self.state.catalog;
        let deletions = catalog
            .repository_deletions(view, repository)
            .map_err(catalog_error)?;
        let mut inventory: BTreeSet<_> = deletions
            .into_iter()
            .map(|(digest, replicated)| InventoryItem::Deletion(digest, replicated))
            .collect();

        let store = &self.state.store;
        let mut cursor = None;
        loop {
            let members = store.repository_members(repository, cursor, INVENTORY_PAGE)?;
            if members.is_empty() {
                break;
            }
            cursor = members.last().copied();
            for digest in members {
                let publication = catalog
                    .publication_state(view, repository, digest)
                    .map_err(catalog_error)?;
                match publication {
                    Some(PublicationState::Published) => {
                        inventory.insert(InventoryItem::Manifest(digest));
                    }
                    Some(PublicationState::Retiring) => {
                        inventory.insert(InventoryItem::RetiringManifest(digest));
                    }
                    Some(PublicationState::Deleted) => continue,
                    None => {}
                }
                inventory.insert(InventoryItem::Blob(digest));
            }
        }

        let mut cursor = None;
        while let Some(tags) = store.tags(repository, cursor.as_deref(), INVENTORY_PAGE)? {
            if tags.is_empty() {
                break;
            }
            cursor = tags.last().cloned();
            for tag in tags {
                if let Some(digest) = catalog
                    .resolve_tag(view, repository, &tag)
                    .map_err(catalog_error)?
                {
                    inventory.insert(InventoryItem::Tag(tag, digest));
                }
            }
        }

        Ok(inventory)
    }

    /// Brings the replacement up to date with a file, publication, or tag saved during the copy.
    async fn replay_inventory_item(
        &self,
        view: ClusterViewId,
        repository: &str,
        replica: &ReplicaPlacement,
        holder: Uuid,
        item: &InventoryItem,
    ) -> Result<()> {
        let (reference, digest) = match item {
            InventoryItem::Deletion(digest, replicated) => {
                let image = RetiredImage {
                    repository: repository.to_owned(),
                    digest: *digest,
                };
                return self
                    .copy_deletion(view, image, replica, holder, *replicated)
                    .await;
            }
            InventoryItem::Blob(digest) => {
                return self
                    .copy_blob(view, repository, replica, holder, *digest)
                    .await;
            }
            InventoryItem::Manifest(digest) | InventoryItem::RetiringManifest(digest) => {
                (digest.to_string(), *digest)
            }
            InventoryItem::Tag(tag, digest) => (tag.clone(), *digest),
        };
        self.copy_manifest_tree(view, repository, replica, holder, &reference, digest)
            .await?;
        if matches!(item, InventoryItem::RetiringManifest(_)) {
            return self
                .retire_on_holder(view, repository, replica, holder, digest)
                .await;
        }

        self.commit_on_holder(view, repository, replica, holder, &reference, digest)
            .await
    }
}
