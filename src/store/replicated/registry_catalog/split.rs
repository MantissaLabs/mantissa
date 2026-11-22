use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Arc;

use mantissa_registry::Digest;
use mantissa_store::codec::StoreValueCodec;
use mantissa_store::database::Database;
use mantissa_store::mst_store::Registers;
use mantissa_store::mvreg::MvReg;
use mantissa_store::uuid_key::UuidKey;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{
    CatalogError, CatalogStore, Partition, RegistryCatalog, RepositoryPlacement, Result, Row,
    RowType, single_placement,
};
use crate::cluster::ClusterViewId;
use crate::cluster::operations::{ClusterOperationRecord, ClusterOperationStage};
use crate::store::replicated::cluster_operations::ClusterOperationStore;

/// Lists the exact published and retiring bytes that a child must retain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RegistryRepository {
    pub(crate) name: String,
    pub(crate) placement: RepositoryPlacement,
    pub(crate) manifests: BTreeSet<Digest>,
    pub(crate) tags: BTreeMap<String, Digest>,
}

impl RegistryCatalog {
    /// Lists repositories that have a release or permanent deletion history for the split preview.
    pub(crate) fn transition_repositories(&self, view: ClusterViewId) -> Result<BTreeSet<String>> {
        let partition = self.partition(view)?;
        let mut names = BTreeSet::new();
        for (_, register) in partition.release_registers()? {
            for row in register.read_values() {
                if let Some(repository) = row.release_repository() {
                    names.insert(repository.to_owned());
                }
            }
        }

        Ok(names)
    }

    /// Keeps split and merge from moving a deletion that still needs its original image holders.
    pub(crate) fn check_transition_deletions(&self, view: ClusterViewId) -> Result<()> {
        let partition = self.partition(view)?;
        for (_, register) in partition.rows(RowType::Deletion)? {
            for row in register.read_values() {
                let Row::Deletion {
                    repository, digest, ..
                } = row
                else {
                    return Err(CatalogError::PlacementConflict);
                };
                if partition.deletion(&repository, digest)? != Some(true) {
                    let error = format!(
                        "finish deleting {repository}@{digest} before preparing a new registry catalog"
                    );
                    return Err(io::Error::other(error).into());
                }
            }
        }

        Ok(())
    }

    /// Finds the manifests still needed for pulls or retries. Any saved deletion hides its digest.
    pub(crate) fn retained_repositories(
        &self,
        view: ClusterViewId,
    ) -> Result<Vec<RegistryRepository>> {
        let partition = self.partition(view)?;
        let mut manifests = BTreeMap::<String, BTreeSet<Digest>>::new();
        for (key, register) in partition.rows(RowType::Publication)? {
            for row in register.read_values() {
                if row.key() != key {
                    return Err(CatalogError::PlacementConflict);
                }
                let Row::Publication {
                    repository, digest, ..
                } = row
                else {
                    return Err(CatalogError::PlacementConflict);
                };
                if partition.deletion(&repository, digest)?.is_some() {
                    continue;
                }

                manifests.entry(repository).or_default().insert(digest);
            }
        }

        let mut tags = BTreeMap::<String, BTreeMap<String, Digest>>::new();
        for (key, register) in partition.rows(RowType::Tag)? {
            let values = register.read_values();
            if values
                .iter()
                .any(|row| matches!(row, Row::TagUnlinked { .. }))
            {
                continue;
            }
            for row in values {
                if row.key() != key {
                    return Err(CatalogError::TagConflict);
                }
                let Row::Tag {
                    repository,
                    tag,
                    digest,
                } = row
                else {
                    return Err(CatalogError::TagConflict);
                };
                if self.is_published(view, &repository, digest)? {
                    let previous = tags
                        .entry(repository.clone())
                        .or_default()
                        .insert(tag.clone(), digest);
                    if previous.is_some_and(|previous| previous != digest) {
                        let error =
                            format!("registry tag {repository}:{tag} has competing digests");
                        return Err(io::Error::other(error).into());
                    }
                }
            }
        }

        manifests
            .into_iter()
            .map(|(name, manifests)| {
                let placement = single_placement(partition.placements(&name)?)?;
                let tags = tags.remove(&name).unwrap_or_default();

                Ok(RegistryRepository {
                    name,
                    placement,
                    manifests,
                    tags,
                })
            })
            .collect()
    }

    /// Records the publication pause before acknowledging that local writes have drained.
    pub(crate) async fn freeze_for_transition(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let row = Row::TransitionFreeze {
            operation,
            released: false,
        };
        if partition
            .store
            .update_value(&row.key(), |current| current.is_none().then_some(row))
            .await?
        {
            self.announce(view);
        }

        Ok(())
    }

    /// Keeps a restarted node paused until it applies the operation or learns it was aborted.
    pub(crate) fn check_transition_writes(
        &self,
        view: ClusterViewId,
        operations: &ClusterOperationStore,
    ) -> Result<()> {
        for operation in self.partition(view)?.frozen_operations()? {
            if !transition_finished(operations, operation)? {
                return Err(CatalogError::Transition(operation));
            }
        }

        Ok(())
    }

    /// Saves the end of a pause before cluster operation history can be pruned.
    pub(crate) async fn release_finished_transitions(
        &self,
        view: ClusterViewId,
        operations: &ClusterOperationStore,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        for operation in partition.frozen_operations()? {
            if !transition_finished(operations, operation)? {
                continue;
            }
            self.discard_merge_catalog(operation)?;

            let row = Row::TransitionFreeze {
                operation,
                released: true,
            };
            if partition
                .store
                .update_value(&row.key(), |current| {
                    (!current.is_some_and(|current| current.as_slice().contains(&row)))
                        .then_some(row)
                })
                .await?
            {
                self.announce(view);
            }
        }

        Ok(())
    }

    /// Requires a local pause so delayed transfers cannot write into a resumed view.
    pub(crate) fn check_transition_frozen(
        &self,
        view: ClusterViewId,
        operation: &ClusterOperationRecord,
    ) -> Result<()> {
        if !matches!(
            operation.stage,
            ClusterOperationStage::Proposed | ClusterOperationStage::Prepared
        ) {
            return Err(CatalogError::Transition(operation.id));
        }

        let row = Row::TransitionFreeze {
            operation: operation.id,
            released: false,
        };
        if self.partition(view)?.has_value(&row.key(), &row)? {
            return Ok(());
        }

        Err(CatalogError::Transition(operation.id))
    }

    /// Announces verified placements together so split commit cannot see a partial copy plan.
    pub(crate) async fn save_split_placements(
        &self,
        view: ClusterViewId,
        operation: Uuid,
        placements: BTreeMap<(ClusterViewId, String), RepositoryPlacement>,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let mut rows = placements
            .into_iter()
            .map(|((target, repository), placement)| {
                let row = Row::SplitPlacement {
                    operation,
                    target,
                    repository,
                    placement,
                };

                (row.key(), row)
            })
            .collect::<Vec<_>>();
        let prepared = Row::SplitPrepared {
            operation,
            release_digest: release_digest(&partition.release_registers()?)?,
        };
        rows.push((prepared.key(), prepared));

        if partition
            .store
            .upsert_many_if(rows.clone(), |_, current, next| {
                current.is_none_or(|current| current.as_slice() == std::slice::from_ref(next))
            })
            .await?
        {
            self.announce(view);
        }

        for (key, row) in rows {
            if !partition.has_value(&key, &row)? {
                return Err(CatalogError::PlacementConflict);
            }
        }

        Ok(())
    }

    /// Builds the child's catalog inside the operation that verified its image copies.
    pub(crate) async fn stage_split_catalog(
        &self,
        source: ClusterViewId,
        operation: Uuid,
        target: ClusterViewId,
        members: &BTreeSet<Uuid>,
    ) -> Result<()> {
        let partition = self.partition(source)?;
        self.check_transition_deletions(source)?;
        let releases = partition.release_registers()?;
        let prepared = Row::SplitPrepared {
            operation,
            release_digest: release_digest(&releases)?,
        };
        if !partition.has_value(&prepared.key(), &prepared)? {
            let error = format!(
                "the source has not received the complete registry catalog for split {operation}"
            );
            return Err(io::Error::other(error).into());
        }

        let mut placements = BTreeMap::new();
        for (key, register) in partition.rows(RowType::SplitPlacement)? {
            for row in register.snapshot().as_slice() {
                let Row::SplitPlacement {
                    operation: staged_operation,
                    target: staged_target,
                    repository,
                    placement,
                } = row
                else {
                    continue;
                };
                if *staged_operation != operation || *staged_target != target {
                    continue;
                }
                if row.key() != key {
                    return Err(CatalogError::PlacementConflict);
                }
                let previous = placements.insert(repository.clone(), placement.clone());
                if previous.is_some() {
                    return Err(CatalogError::PlacementConflict);
                }
            }
        }
        for repository in self.retained_repositories(source)? {
            let placement = placements
                .get(&repository.name)
                .ok_or(CatalogError::InsufficientHolders)?;
            if placement.required_replicas != repository.placement.required_replicas {
                return Err(CatalogError::ReplicaCount);
            }
            if placement.holders.len() != usize::from(placement.required_replicas) {
                return Err(CatalogError::InsufficientHolders);
            }
            if !placement.holders.is_subset(members) {
                return Err(CatalogError::PlacementConflict);
            }
        }

        let placements = placements
            .into_iter()
            .map(|(repository, placement)| Row::Placement {
                repository,
                placement,
            });
        let directory = tempfile::tempdir_in(&self.state.path)?;
        let file = directory.path().join("catalog.redb");
        self.build_catalog_file(&file, releases, placements).await?;
        std::fs::rename(&file, self.split_catalog_path(operation, target))?;
        std::fs::File::open(&self.state.path)?.sync_all()?;

        Ok(())
    }

    /// Activates only the file that this exact split prepared for the assigned child.
    pub(crate) fn activate_split_catalog(
        &self,
        source: ClusterViewId,
        operation: Uuid,
        target: ClusterViewId,
        registry_enabled: bool,
    ) -> Result<()> {
        if !registry_enabled && self.transition_repositories(source)?.is_empty() {
            return Ok(());
        }

        // Keep the prepared file until topology has durably recorded the view switch.
        let directory = tempfile::tempdir_in(&self.state.path)?;
        let file = directory.path().join("catalog.redb");
        std::fs::hard_link(self.split_catalog_path(operation, target), &file)?;
        self.install_catalog_file(target, &file)
    }

    /// Removes the staging link once the committed child owns the catalog.
    pub(crate) fn discard_split_catalog(
        &self,
        operation: Uuid,
        target: ClusterViewId,
    ) -> io::Result<()> {
        match std::fs::remove_file(self.split_catalog_path(operation, target)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Keeps failed and retried splits from overwriting each other's inactive catalogs.
    fn split_catalog_path(&self, operation: Uuid, target: ClusterViewId) -> std::path::PathBuf {
        self.state
            .path
            .join(format!("split-{operation}-{target}.redb"))
    }

    /// Writes the complete inactive view file before topology can switch to it.
    pub(super) async fn replace_inactive_catalog(
        &self,
        target: ClusterViewId,
        releases: Registers<UuidKey, MvReg<Row, Uuid>>,
        records: impl IntoIterator<Item = Row>,
    ) -> Result<()> {
        let staged = tempfile::tempdir_in(&self.state.path)?;
        let staged_path = staged.path().join("catalog.redb");
        self.build_catalog_file(&staged_path, releases, records)
            .await?;
        self.install_catalog_file(target, &staged_path)
    }

    /// Writes release and placement records into a new file before it can be opened for serving.
    async fn build_catalog_file(
        &self,
        path: &std::path::Path,
        releases: Registers<UuidKey, MvReg<Row, Uuid>>,
        records: impl IntoIterator<Item = Row>,
    ) -> Result<()> {
        let database = Arc::new(Database::create(path).map_err(io::Error::other)?);
        let child = CatalogStore::open(database, self.state.node)?;
        child
            .apply_delta_chunk_update_mst(releases, Vec::new())
            .await?;
        let rows = records.into_iter().map(|row| (row.key(), row));
        child.upsert_many_if(rows, |_, _, _| true).await?;

        Ok(())
    }

    /// Replaces the inactive catalog before topology can expose the new view.
    fn install_catalog_file(&self, target: ClusterViewId, path: &std::path::Path) -> Result<()> {
        let files = self.state.files.lock();
        if files
            .get(&target)
            .is_some_and(|store| store.strong_count() != 0)
        {
            return Err(CatalogError::View);
        }

        // A retry replaces the entire inactive catalog so an abandoned transition cannot leave rows.
        std::fs::rename(path, self.state.path.join(format!("{target}.redb")))?;
        std::fs::File::open(&self.state.path)?.sync_all()?;

        Ok(())
    }
}

impl Partition {
    /// Keeps completed aborts effective even when a peer later sends an earlier freeze row.
    fn frozen_operations(&self) -> Result<Vec<Uuid>> {
        let mut frozen = Vec::new();
        for (_, register) in self.rows(RowType::TransitionFreeze)? {
            let values = register.read_values();
            if values
                .iter()
                .any(|row| matches!(row, Row::TransitionFreeze { released: true, .. }))
            {
                continue;
            }

            for row in values {
                if let Row::TransitionFreeze { operation, .. } = row {
                    frozen.push(operation);
                }
            }
        }

        Ok(frozen)
    }

    /// Preserves immutable tags and positive deletion records without copying view credentials.
    pub(super) fn release_registers(&self) -> Result<Registers<UuidKey, MvReg<Row, Uuid>>> {
        let mut releases = Vec::new();
        for kind in [
            RowType::Tag,
            RowType::Publication,
            RowType::Deletion,
            RowType::Durability,
            RowType::GuestRelease,
            RowType::GuestSelection,
        ] {
            releases.extend(self.rows(kind)?);
        }

        Ok(releases)
    }
}

/// Hashes release values in a stable order so a lagging member cannot install a partial catalog.
fn release_digest(releases: &Registers<UuidKey, MvReg<Row, Uuid>>) -> Result<[u8; 32]> {
    let mut digest = blake3::Hasher::new();
    for (key, register) in releases {
        let values = register.snapshot();
        digest.update(key.as_ref());
        for row in values.as_slice() {
            let bytes = row.encode_store_value()?;
            digest.update(&(bytes.len() as u64).to_be_bytes());
            digest.update(&bytes);
        }
    }

    Ok(*digest.finalize().as_bytes())
}

/// Opens a frozen view only after this node durably applies the transition or learns it was aborted.
fn transition_finished(operations: &ClusterOperationStore, operation: Uuid) -> Result<bool> {
    if operations
        .get_record(operation)?
        .is_some_and(|saved| saved.stage == ClusterOperationStage::Aborted)
    {
        return Ok(true);
    }

    Ok(operations.commit_side_effects_applied(operation)?)
}

impl Row {
    /// Names only records that describe a release or prevent its reappearance.
    fn release_repository(&self) -> Option<&str> {
        match self {
            Self::Tag { repository, .. }
            | Self::TagUnlinked { repository, .. }
            | Self::Publication { repository, .. }
            | Self::Deletion { repository, .. } => Some(repository),
            _ => None,
        }
    }
}
