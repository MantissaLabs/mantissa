use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::split::RegistryRepository;
use super::{CatalogError, RegistryCatalog, Result, Row};
use crate::cluster::ClusterViewId;

pub(crate) const MAX_REGISTRY_SNAPSHOT_BYTES: usize = 4 * 1024 * 1024;

/// Carries release records and the verified placements that can serve them after a merge.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub(crate) struct RegistryCatalogSnapshot {
    records: Vec<Row>,
    pub(crate) repositories: Vec<RegistryRepository>,
}

impl RegistryCatalogSnapshot {
    /// Compares both old views before choosing any placements for the merged registry.
    pub(crate) fn merge(self, destination: Self) -> Result<Self> {
        self.check_deleted_releases(&destination)?;
        destination.check_deleted_releases(&self)?;

        let mut records = BTreeMap::new();
        for row in self.records.into_iter().chain(destination.records) {
            let key = row.key();
            match records.get(&key) {
                None => {
                    records.insert(key, row);
                }
                Some(previous) if previous == &row => {}
                Some(_) => return Err(conflicting_record(&row)),
            }
        }

        let mut repositories: BTreeMap<_, _> = destination
            .repositories
            .into_iter()
            .map(|repository| (repository.name.clone(), repository))
            .collect();
        for source in self.repositories {
            if let Some(destination) = repositories.get(&source.name) {
                if has_all_releases(destination, &source) {
                    continue;
                }
                if !has_all_releases(&source, destination) {
                    let error = format!(
                        "repository {} needs verified copies of releases from both views before merge",
                        source.name
                    );
                    return Err(io::Error::other(error).into());
                }
            }
            repositories.insert(source.name.clone(), source);
        }

        Ok(Self {
            records: records.into_values().collect(),
            repositories: repositories.into_values().collect(),
        })
    }

    /// Treats a live release in one view and a deletion in the other as a conflict.
    fn check_deleted_releases(&self, other: &Self) -> Result<()> {
        let live: BTreeMap<_, _> = other
            .repositories
            .iter()
            .map(|repository| (repository.name.as_str(), &repository.manifests))
            .collect();
        for row in &self.records {
            let Row::Deletion {
                repository, digest, ..
            } = row
            else {
                continue;
            };
            if live
                .get(repository.as_str())
                .is_some_and(|manifests| manifests.contains(digest))
            {
                let error = format!(
                    "registry image {repository}@{digest} was deleted in one view and is still available in the other"
                );
                return Err(io::Error::other(error).into());
            }
        }

        Ok(())
    }

    /// Builds the catalog rows for the selected placements without importing source grants.
    fn into_records(self) -> Vec<Row> {
        let mut records = self.records;
        records.extend(
            self.repositories
                .into_iter()
                .map(|repository| Row::Placement {
                    repository: repository.name,
                    placement: repository.placement,
                }),
        );

        records
    }
}

impl RegistryCatalog {
    /// Reads normalized release records from a paused view for merge comparison.
    pub(crate) fn merge_snapshot(&self, view: ClusterViewId) -> Result<RegistryCatalogSnapshot> {
        self.check_transition_deletions(view)?;
        let repositories = self.retained_repositories(view)?;
        let mut records = BTreeSet::new();
        for (_, register) in self.partition(view)?.release_registers()? {
            let snapshot = register.snapshot();
            let values = snapshot.as_slice();
            if let Some(row) = values.iter().find(|row| is_terminal_release_record(row)) {
                records.insert(row.clone());
                continue;
            }
            if values.len() > 1 {
                return Err(conflicting_record(&values[0]));
            }
            records.extend(values.iter().cloned());
        }

        Ok(RegistryCatalogSnapshot {
            records: records.into_iter().collect(),
            repositories,
        })
    }

    /// Stores the checked merge result before this node can acknowledge preflight.
    pub(crate) fn stage_merge_catalog(&self, operation: Uuid, bytes: &[u8]) -> Result<()> {
        let path = self.merge_catalog_path(operation);
        match std::fs::read(&path) {
            Ok(existing) if existing == bytes => {
                std::fs::File::open(&self.state.path)?.sync_all()?;
                return Ok(());
            }
            Ok(_) => return Err(CatalogError::PlacementConflict),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }

        let mut temporary = tempfile::NamedTempFile::new_in(&self.state.path)?;
        temporary.write_all(bytes)?;
        temporary.as_file().sync_all()?;
        temporary
            .persist_noclobber(path)
            .map_err(|error| error.error)?;
        std::fs::File::open(&self.state.path)?.sync_all()?;

        Ok(())
    }

    /// Removes the local plan after the operation's commit or abort is already durable.
    pub(crate) fn discard_merge_catalog(&self, operation: Uuid) -> io::Result<()> {
        match std::fs::remove_file(self.merge_catalog_path(operation)) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Applies the staged release records before the source and destination can share one view.
    pub(crate) async fn install_merge_catalog(
        &self,
        operation: Uuid,
        source: ClusterViewId,
        target: ClusterViewId,
    ) -> Result<()> {
        let bytes = std::fs::read(self.merge_catalog_path(operation))?;
        let snapshot: RegistryCatalogSnapshot =
            serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let records = snapshot.into_records();
        if source != target {
            return self
                .replace_inactive_catalog(target, Vec::new(), records)
                .await;
        }

        let partition = self.partition(target)?;
        let rows = records
            .into_iter()
            .map(|row| (row.key(), row))
            .collect::<Vec<_>>();
        if partition.store.upsert_many_if(rows, |_, _, _| true).await? {
            self.announce(target);
        }

        Ok(())
    }

    /// Locates the local plan by operation so another merge cannot use abandoned data.
    fn merge_catalog_path(&self, operation: Uuid) -> PathBuf {
        self.state.path.join(format!("merge-{operation}.json"))
    }
}

/// Checks whether one already verified placement can serve every release and tag from both views.
fn has_all_releases(candidate: &RegistryRepository, other: &RegistryRepository) -> bool {
    if candidate.placement.required_replicas < other.placement.required_replicas {
        return false;
    }
    if !other.manifests.is_subset(&candidate.manifests) {
        return false;
    }

    other
        .tags
        .iter()
        .all(|(tag, digest)| candidate.tags.get(tag) == Some(digest))
}

/// Selects the local winner when stale publication or tag rows remain beside a terminal record.
fn is_terminal_release_record(row: &Row) -> bool {
    matches!(
        row,
        Row::TagUnlinked { .. }
            | Row::Publication { retired: true, .. }
            | Row::Deletion {
                replicated: true,
                ..
            }
    )
}

/// Names the exact release or tag that needs a decision before merging the views.
fn conflicting_record(row: &Row) -> CatalogError {
    let error = match row {
        Row::Tag {
            repository, tag, ..
        }
        | Row::TagUnlinked { repository, tag } => {
            format!("registry tag {repository}:{tag} has conflicting versions")
        }
        Row::Publication {
            repository, digest, ..
        }
        | Row::Deletion {
            repository, digest, ..
        } => {
            format!("registry image {repository}@{digest} has conflicting publication records")
        }
        _ => "registry catalogs have conflicting records".to_owned(),
    };

    io::Error::other(error).into()
}
