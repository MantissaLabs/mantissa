//! Replicated registry metadata. The content store owns image bytes and upload sessions.

mod guest;
mod images;
mod merge;
mod placement;
mod restore;
mod split;

pub(crate) use guest::{GuestRelease, MANAGED_GUEST_REPOSITORY};
pub(crate) use images::ImageListPage;
pub(crate) use merge::{MAX_REGISTRY_SNAPSHOT_BYTES, RegistryCatalogSnapshot};
pub(crate) use placement::{HolderReplacement, PlacementRepair};
pub use placement::{RegistryStorageConfig, RepositoryPlacement, StorageCandidate};
pub use restore::mark_registry_restore;
#[cfg(feature = "testkit")]
pub(crate) use restore::save_restore_peers;
pub(crate) use split::RegistryRepository;

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::cluster::{ClusterViewId, ClusterViewState};
use mantissa_protocol::sync::Domain;
use mantissa_registry::{ContentStore, Digest, Grant, GrantReader, GrantRecord, ManifestReference};
use mantissa_store::adapter::StoreMvRegAdapterSorted;
use mantissa_store::codec::StoreValueCodec;
use mantissa_store::database::Database;
use mantissa_store::error::Error as StoreError;
use mantissa_store::hash::XXHash128;
use mantissa_store::mst_store::CrdtMstStore;
use mantissa_store::table_set::TableSet;
use mantissa_store::uuid_key::UuidKey;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use uuid::Uuid;

use super::registry::ReplicatedStoreEntry;

/// Explains why a placement, release, or grant could not be used in this view.
#[derive(Debug, thiserror::Error)]
pub enum CatalogError {
    #[error(
        "registry replica count must be between 1 and {}",
        placement::MAX_REPLICAS
    )]
    ReplicaCount,
    #[error("not enough eligible registry storage members for the required replicas")]
    InsufficientHolders,
    #[error("repository has competing holder placements")]
    PlacementConflict,
    #[error("registry tag is already bound to a different digest")]
    ImmutableTag,
    #[error("registry tag has competing digests")]
    TagConflict,
    #[error("registry digest has been retired")]
    Retired,
    #[error("registry catalog request is outside the active view")]
    View,
    #[error("registry catalog is closed")]
    Closed,
    #[error("registry changes are paused for cluster operation {0}")]
    Transition(Uuid),
    #[error("registry recovery is waiting for current catalog records")]
    Recovering,
    #[error(
        "the cluster has conflicting guest selections. Run mantissa guest install to choose one"
    )]
    GuestConflict,
    #[error(transparent)]
    Registry(#[from] mantissa_registry::Error),
    #[error(transparent)]
    Store(#[from] Box<StoreError>),
    #[error(transparent)]
    Io(#[from] io::Error),
}

type Result<T> = std::result::Result<T, CatalogError>;

/// Tells readers whether new workloads can use a published manifest.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum PublicationState {
    Published,
    Retiring,
    Deleted,
}
type CatalogStore =
    CrdtMstStore<StoreMvRegAdapterSorted<UuidKey, Row, Uuid>, XXHash128, CatalogTables>;

struct CatalogTables;

impl TableSet for CatalogTables {
    const VALUES: &'static str = "registry_catalog";
    const TOMBS: &'static str = "registry_catalog_tombs";
    const TOMBS_BY_OBSERVED: &'static str = "registry_catalog_tombs_by_observed";
    const META: &'static str = "registry_catalog_meta";
}

/// Keeps each view in a separate MST so a root or range cannot include another view's grants.
#[derive(Clone)]
pub struct RegistryCatalog {
    state: Arc<CatalogState>,
}

struct CatalogState {
    path: PathBuf,
    _temporary: Option<tempfile::TempDir>,
    view: ClusterViewState,
    node: Uuid,
    policy: RegistryStorageConfig,
    changed: Arc<tokio::sync::Notify>,
    files: Mutex<BTreeMap<ClusterViewId, std::sync::Weak<CatalogStore>>>,
    active: Mutex<ActiveCatalog>,
    recovery_pending: std::sync::atomic::AtomicBool,
    backed_up_peers: std::sync::OnceLock<BTreeSet<Uuid>>,
}

enum ActiveCatalog {
    Unopened,
    Open {
        view: ClusterViewId,
        partition: Arc<Partition>,
    },
    Closed,
}

struct Partition {
    store: Arc<CatalogStore>,
    placements: Mutex<Option<PlacementIndex>>,
}

struct PlacementIndex {
    generation: u64,
    by_holder: BTreeMap<Uuid, BTreeSet<String>>,
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
enum Row {
    Placement {
        repository: String,
        placement: RepositoryPlacement,
    },
    Tag {
        repository: String,
        tag: String,
        digest: Digest,
    },
    TagUnlinked {
        repository: String,
        tag: String,
    },
    Publication {
        repository: String,
        digest: Digest,
        retired: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        snapshot_key_id: Option<Uuid>,
    },
    Grant {
        id: Uuid,
        record: GrantRecord,
    },
    Storage {
        node: Uuid,
        available_bytes: Option<u64>,
    },
    Durability {
        replicas: u16,
    },
    Replacement {
        repository: String,
        replacement: HolderReplacement,
        complete: bool,
    },
    Deletion {
        repository: String,
        digest: Digest,
        replicated: bool,
    },
    TransitionFreeze {
        operation: Uuid,
        released: bool,
    },
    SplitPlacement {
        operation: Uuid,
        target: ClusterViewId,
        repository: String,
        placement: RepositoryPlacement,
    },
    SplitPrepared {
        operation: Uuid,
        release_digest: [u8; 32],
    },
    GuestRelease(GuestRelease),
    GuestSelection {
        digest: Digest,
        explicit: bool,
    },
}

#[derive(Clone, Copy)]
enum RowType {
    Placement = 1,
    Tag = 2,
    Publication = 3,
    Grant = 4,
    Storage = 5,
    Durability = 6,
    Replacement = 7,
    Deletion = 8,
    TransitionFreeze = 9,
    SplitPlacement = 10,
    SplitPrepared = 11,
    GuestRelease = 12,
    GuestSelection = 13,
    Snapshot = 14,
}

/// Only the agent publisher can write a verified disk to this namespace.
pub(crate) fn is_snapshot_repository(repository: &str) -> bool {
    repository.starts_with("snapshots/")
}

/// Keep snapshots together so key grants and collection can skip ordinary
/// images. The digest stays in the same register through retirement.
fn publication_key(repository: &str, digest: Digest) -> UuidKey {
    let kind = if is_snapshot_repository(repository) {
        RowType::Snapshot
    } else {
        RowType::Publication
    };

    kind.key(&[repository.as_bytes(), digest.to_string().as_bytes()])
}

impl RegistryCatalog {
    /// Returns the configured target used for new repository placements.
    pub(crate) fn replica_target(&self) -> u16 {
        self.state.policy.replicas
    }

    /// Bounds temporary layer storage separately from the repository's durable replicas.
    pub(crate) fn read_cache_bytes(&self) -> u64 {
        self.state.policy.read_cache_bytes
    }

    /// Returns whether writes have crossed the one-way transition to the target replica count.
    pub(crate) fn requires_full_replication(
        &self,
        view: ClusterViewId,
        replicas: u16,
    ) -> Result<bool> {
        let key = RowType::Durability.key(&[&replicas.to_be_bytes()]);
        self.partition(view)?
            .has_value(&key, &Row::Durability { replicas })
    }

    /// Stores the one-way transition so future node loss cannot reopen registry bootstrap.
    pub(crate) async fn require_full_replication(
        &self,
        view: ClusterViewId,
        replicas: u16,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let row = Row::Durability { replicas };
        let changed = partition
            .store
            .update_value(&row.key(), |current| current.is_none().then_some(row))
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Writes the first placement or extends a provisional holder set after copying its content.
    pub(crate) async fn install_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: RepositoryPlacement,
    ) -> Result<()> {
        mantissa_registry::validate_repository(repository)?;
        placement.validate()?;
        let partition = self.partition(view)?;
        let row = Row::Placement {
            repository: repository.to_owned(),
            placement: placement.clone(),
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| {
                let Some(current) = current else {
                    return Some(row);
                };
                if current.as_slice().len() != 1 {
                    return None;
                }
                let Row::Placement {
                    repository: current_repository,
                    placement: previous,
                } = &current.as_slice()[0]
                else {
                    return None;
                };
                if current_repository != repository
                    || previous.required_replicas != placement.required_replicas
                {
                    return None;
                }
                if previous.owner != placement.owner {
                    return None;
                }
                if previous.revision != placement.revision {
                    return None;
                }
                if previous.holders == placement.holders
                    || !previous.holders.is_subset(&placement.holders)
                {
                    return None;
                }

                Some(row)
            })
            .await?;
        let persisted = single_placement(partition.placements(repository)?)?;
        if persisted != placement {
            return Err(CatalogError::PlacementConflict);
        }
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Chooses a holder set while preserving the configured target through bootstrap.
    pub(crate) fn choose_holders(
        &self,
        repository: &str,
        replicas: u16,
        available: u16,
        needed_bytes: u64,
        candidates: &[StorageCandidate],
    ) -> Result<RepositoryPlacement> {
        let mut placement =
            RepositoryPlacement::select(repository, available, needed_bytes, candidates)?;
        placement.required_replicas = replicas;

        Ok(placement)
    }

    /// Checks a peer's placement before accepting data transfers or recording publication.
    pub(crate) fn check_placement(&self, placement: &RepositoryPlacement) -> Result<()> {
        placement.validate()
    }

    /// Reads the agreed plan and whether every new holder activated it.
    /// A peer can still report the earlier write pause for a completed plan.
    /// Only a different plan for this revision is a conflict.
    pub(crate) fn replacement_at(
        &self,
        view: ClusterViewId,
        repository: &str,
        revision: u64,
    ) -> Result<Option<(HolderReplacement, bool)>> {
        let key = RowType::Replacement.key(&[repository.as_bytes(), &revision.to_be_bytes()]);
        let rows = self.partition(view)?.values(&key)?;
        let mut plan = None;
        let mut completed = false;
        for row in rows {
            if row.key() != key {
                continue;
            }
            let Row::Replacement {
                repository: name,
                replacement,
                complete,
            } = row
            else {
                continue;
            };
            if name != repository {
                continue;
            }

            if plan.as_ref().is_some_and(|known| known != &replacement) {
                return Err(CatalogError::PlacementConflict);
            }

            plan = Some(replacement);
            completed |= complete;
        }

        Ok(plan.map(|replacement| (replacement, completed)))
    }

    /// Persists the old placement's write pause before a replacement can become active.
    pub(crate) async fn pause_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        mantissa_registry::validate_repository(repository)?;
        replacement.validate()?;
        let partition = self.partition(view)?;
        let row = Row::Replacement {
            repository: repository.to_owned(),
            replacement: replacement.clone(),
            complete: false,
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| current.is_none().then_some(row))
            .await?;
        let recorded = self.replacement_at(view, repository, replacement.previous.revision)?;
        if recorded.is_none_or(|(plan, _)| plan != *replacement) {
            return Err(CatalogError::PlacementConflict);
        }
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Commits the coordinator's placement and completion together after every
    /// holder acknowledged activation. Sync may have changed either register
    /// during the transfer, so check both under the same store lock.
    pub(crate) async fn finish_replacement(
        &self,
        view: ClusterViewId,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let next = Row::Placement {
            repository: repository.to_owned(),
            placement: replacement.next.clone(),
        };
        let completed = Row::Replacement {
            repository: repository.to_owned(),
            replacement: replacement.clone(),
            complete: true,
        };
        let entries = [(next.key(), next), (completed.key(), completed)];
        let committed = partition
            .store
            .upsert_many_if(entries, |_, current, _| {
                let Some(rows) = current else {
                    return false;
                };

                rows.as_slice().iter().all(|row| match row {
                    Row::Placement {
                        repository: name,
                        placement,
                    } => name == repository && replacement.includes(placement),
                    Row::Replacement {
                        repository: name,
                        replacement: plan,
                        ..
                    } => name == repository && plan == replacement,
                    _ => false,
                })
            })
            .await?;
        if !committed {
            return Err(CatalogError::PlacementConflict);
        }

        self.announce(view);
        Ok(())
    }

    /// Activates verified holders only while the previous placement is still the known predecessor.
    pub(crate) async fn replace_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
        replacement: &HolderReplacement,
    ) -> Result<()> {
        self.pause_placement(view, repository, replacement).await?;
        let partition = self.partition(view)?;
        let row = Row::Placement {
            repository: repository.to_owned(),
            placement: replacement.next.clone(),
        };
        let previous = Row::Placement {
            repository: repository.to_owned(),
            placement: replacement.previous.clone(),
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| match current {
                Some(current) if current.as_slice() == [previous] => Some(row),
                _ => None,
            })
            .await?;

        // A retry can find the activated placement alongside a returning
        // holder's old write. Leave both intact until completion reaches us.
        let placements = partition.placements(repository)?;
        if !placements.contains(&replacement.next)
            || placements
                .iter()
                .any(|placement| !replacement.includes(placement))
        {
            return Err(CatalogError::PlacementConflict);
        }
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Opens the catalog alongside node state and binds its operations to the active view.
    pub(crate) fn new(
        database: &Database,
        view: ClusterViewState,
        node: Uuid,
        policy: RegistryStorageConfig,
    ) -> Result<Self> {
        policy.validate()?;

        let (path, temporary) = match database.file_path() {
            Some(path) => (path.with_extension("registry-catalog"), None),
            None => {
                let temporary = tempfile::tempdir()?;
                (temporary.path().to_owned(), Some(temporary))
            }
        };
        create_catalog_directory(&path)?;
        let recovery_pending = restore::has_restore_marker(&path)?;

        let state = Arc::new(CatalogState {
            path,
            _temporary: temporary,
            view,
            node,
            policy,
            changed: Arc::new(tokio::sync::Notify::new()),
            files: Mutex::new(BTreeMap::new()),
            active: Mutex::new(ActiveCatalog::Unopened),
            recovery_pending: std::sync::atomic::AtomicBool::new(recovery_pending),
            backed_up_peers: std::sync::OnceLock::new(),
        });

        Ok(Self { state })
    }

    /// Releases the headless node's open database when the runtime exits.
    /// Peer sessions may still hold a catalog clone. Closing the shared state keeps those
    /// sessions from reopening the database before the replacement node starts.
    pub(crate) fn close(&self) {
        *self.state.active.lock() = ActiveCatalog::Closed;
    }

    /// Pins sync to the catalog for the requested view across roots, ranges, and delta application.
    pub(crate) fn sync_entry(&self, view: ClusterViewId) -> Result<ReplicatedStoreEntry> {
        let partition = self.partition(view)?;
        Ok(ReplicatedStoreEntry::new(
            Domain::RegistryCatalog,
            partition.store.clone(),
        ))
    }

    /// Opens the current view once while allowing an in-flight sync to finish on its own tree.
    fn partition(&self, view: ClusterViewId) -> Result<Arc<Partition>> {
        let mut active = self.state.active.lock();
        if self.state.view.active_view() != view {
            return Err(CatalogError::View);
        }

        match &*active {
            ActiveCatalog::Open {
                view: current,
                partition,
            } if *current == view => return Ok(partition.clone()),
            ActiveCatalog::Closed => return Err(CatalogError::Closed),
            _ => {}
        }

        let mut files = self.state.files.lock();
        files.retain(|_, handle| handle.strong_count() > 0);
        let store = if let Some(existing) = files.get(&view).and_then(std::sync::Weak::upgrade) {
            existing
        } else {
            let file = self.state.path.join(format!("{view}.redb"));
            let database = Arc::new(Database::create(file).map_err(io::Error::other)?);
            let store = Arc::new(CatalogStore::open(database, self.state.node)?);
            files.insert(view, Arc::downgrade(&store));
            store
        };

        let partition = Arc::new(Partition {
            store,
            placements: Mutex::new(None),
        });
        *active = ActiveCatalog::Open {
            view,
            partition: partition.clone(),
        };

        Ok(partition)
    }

    /// Wakes the gossip task after a change in the active catalog.
    pub(crate) fn announce(&self, view: ClusterViewId) {
        if self.state.view.active_view() == view {
            self.state.changed.notify_one();
        }
    }

    /// Lets the local gossip task coalesce catalog changes into repair hints.
    pub(crate) fn changes(&self) -> Arc<tokio::sync::Notify> {
        self.state.changed.clone()
    }

    /// Imports the verifiers once before exposing registry credentials through the catalog.
    pub(crate) async fn import_grants(&self, content: &ContentStore) -> Result<()> {
        if self.recovery_pending() {
            return Ok(());
        }
        let view = self.state.view.active_view();
        let previous = content.grant_records(&view.to_string())?;
        if previous.is_empty() {
            return Ok(());
        }

        let partition = self.partition(view)?;
        let mut imported = Vec::with_capacity(previous.len());
        for (id, record) in previous {
            let row = Row::Grant { id, record };
            let key = row.key();
            let changed = partition
                .store
                .update_value(&key, |current| current.is_none().then_some(row))
                .await?;
            if changed {
                self.announce(view);
            }
            imported.push(id);
        }
        content.clear_imported_grants(&view.to_string(), &imported)?;

        Ok(())
    }

    /// Advertises available registry bytes to peers that may allocate a new repository.
    pub(crate) async fn refresh_storage(&self, content: &ContentStore) -> Result<()> {
        const CAPACITY_STEP: u64 = 64 * 1024 * 1024;
        if self.recovery_pending() {
            return Ok(());
        }
        let view = self.state.view.active_view();
        let partition = self.partition(view)?;
        let available_bytes = if self.state.policy.enabled {
            let bytes = content.placement_headroom()?;
            // Round down to avoid advertising every small change in disk usage.
            Some(bytes / CAPACITY_STEP * CAPACITY_STEP)
        } else {
            None
        };
        let row = Row::Storage {
            node: self.state.node,
            available_bytes,
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| {
                if current.is_some_and(|values| values.as_slice() == std::slice::from_ref(&row)) {
                    return None;
                }

                Some(row)
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Reads capacity samples by node so placement can combine them with live membership.
    pub(crate) fn storage_capacity(&self, view: ClusterViewId) -> Result<BTreeMap<Uuid, u64>> {
        let partition = self.partition(view)?;
        let mut capacity = BTreeMap::new();
        for (key, register) in partition.rows(RowType::Storage)? {
            let values = register.snapshot();
            if let [
                row @ Row::Storage {
                    node,
                    available_bytes: Some(bytes),
                },
            ] = values.as_slice()
                && row.key() == key
            {
                capacity.insert(*node, *bytes);
            }
        }

        Ok(capacity)
    }

    /// Persists the verifier before showing the new login secret to the local administrator.
    pub async fn create_grant(
        &self,
        spec: mantissa_registry::GrantSpec,
    ) -> Result<(Uuid, zeroize::Zeroizing<String>)> {
        if self.recovery_pending() {
            return Err(CatalogError::Recovering);
        }
        let view = self.state.view.active_view();
        let partition = self.partition(view)?;
        let (id, record, secret) = GrantRecord::issue(spec)?;
        let row = Row::Grant { id, record };
        partition.store.upsert(&row.key(), row).await?;
        self.announce(view);

        Ok((id, secret))
    }

    /// Lists the current view's grant metadata using the grant-only Redb key range.
    pub fn list_grants(&self) -> Result<Vec<Grant>> {
        let partition = self.partition(self.state.view.active_view())?;
        let rows = partition.rows(RowType::Grant)?;
        let mut grants = Vec::with_capacity(rows.len());
        for (key, register) in rows {
            if let Some((id, record)) = select_grant(&key, register.read_values()) {
                grants.push(Grant {
                    id,
                    spec: record.spec,
                    revoked: record.revoked,
                });
            }
        }

        Ok(grants)
    }

    /// Makes revocation dominate all concurrent observations of the same login grant.
    pub async fn revoke_grant(&self, id: Uuid) -> Result<bool> {
        if self.recovery_pending() {
            return Err(CatalogError::Recovering);
        }
        let view = self.state.view.active_view();
        let partition = self.partition(view)?;
        let key = RowType::Grant.key(&[id.as_bytes()]);
        let mut found = false;
        let changed = partition
            .store
            .update_value(&key, |current| {
                let (_, mut record) = select_grant(&key, current?.as_slice().to_vec())?;
                found = true;
                if record.revoked {
                    return None;
                }

                record.revoked = true;
                Some(Row::Grant { id, record })
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(found)
    }

    /// Returns a stored placement by repository without scanning other catalog records.
    pub fn placements(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> Result<BTreeSet<RepositoryPlacement>> {
        mantissa_registry::validate_repository(repository)?;
        let partition = self.partition(view)?;
        partition.placements(repository)
    }

    /// Allocates a repository once and uses its recorded replica count on later requests.
    pub async fn plan_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
        needed_bytes: u64,
        candidates: &[StorageCandidate],
    ) -> Result<RepositoryPlacement> {
        mantissa_registry::validate_repository(repository)?;
        let partition = self.partition(view)?;
        let existing = partition.placements(repository)?;
        if !existing.is_empty() {
            return single_placement(existing);
        }

        let placement = RepositoryPlacement::select(
            repository,
            self.state.policy.replicas,
            needed_bytes,
            candidates,
        )?;
        let row = Row::Placement {
            repository: repository.to_owned(),
            placement,
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| current.is_none().then_some(row))
            .await?;
        if changed {
            self.announce(view);
        }

        single_placement(partition.placements(repository)?)
    }

    /// Finds repositories that may need repair after one holder is lost.
    pub fn repositories_for_holder(
        &self,
        view: ClusterViewId,
        holder: Uuid,
    ) -> Result<BTreeSet<String>> {
        self.with_holder_repositories(view, holder, |repositories| {
            repositories.cloned().unwrap_or_default()
        })
    }

    /// Advances the integrity scan without cloning the holder's complete repository list.
    pub(crate) fn next_repository_for_holder(
        &self,
        view: ClusterViewId,
        holder: Uuid,
        after: &str,
    ) -> Result<Option<String>> {
        use std::ops::Bound::{Excluded, Unbounded};

        self.with_holder_repositories(view, holder, |repositories| {
            repositories?
                .range::<str, _>((Excluded(after), Unbounded))
                .next()
                .cloned()
        })
    }

    /// Shares the derived placement index between lookups and holder maintenance.
    fn with_holder_repositories<T>(
        &self,
        view: ClusterViewId,
        holder: Uuid,
        read: impl FnOnce(Option<&BTreeSet<String>>) -> T,
    ) -> Result<T> {
        let partition = self.partition(view)?;
        let generation = partition.store.change_clock();
        let mut cache = partition.placements.lock();
        if let Some(index) = cache.as_ref()
            && index.generation == generation
        {
            return Ok(read(index.by_holder.get(&holder)));
        }

        let mut by_holder = BTreeMap::<_, BTreeSet<_>>::new();
        for (key, register) in partition.rows(RowType::Placement)? {
            for entry in register.entries() {
                let row = entry.value();
                let Row::Placement {
                    repository,
                    placement,
                } = row
                else {
                    continue;
                };
                if row.key() != key {
                    continue;
                }

                for node in &placement.holders {
                    by_holder
                        .entry(*node)
                        .or_default()
                        .insert(repository.clone());
                }
            }
        }

        let repositories = read(by_holder.get(&holder));
        *cache = Some(PlacementIndex {
            generation,
            by_holder,
        });

        Ok(repositories)
    }

    /// Records a verified publication and its optional immutable version in one durable write.
    pub async fn record_publication(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: Option<&str>,
        digest: Digest,
    ) -> Result<()> {
        if self
            .stage_publication(view, repository, tag, digest, None)
            .await?
        {
            self.announce(view);
        }

        Ok(())
    }

    /// Persists a holder's publication record while the owner waits for the other holders.
    pub(crate) async fn stage_publication(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: Option<&str>,
        digest: Digest,
        snapshot_key_id: Option<Uuid>,
    ) -> Result<bool> {
        let publication = Row::Publication {
            repository: repository.to_owned(),
            digest,
            retired: false,
            snapshot_key_id,
        };
        publication.validate()?;

        let partition = self.partition(view)?;
        if partition.deletion(repository, digest)?.is_some() {
            return Err(CatalogError::Retired);
        }

        let mut rows = vec![(publication.key(), publication)];
        if let Some(tag) = tag {
            ManifestReference::Tag(tag).validate()?;
            let binding = Row::Tag {
                repository: repository.to_owned(),
                tag: tag.to_owned(),
                digest,
            };
            rows.push((binding.key(), binding));
        }

        let mut already_recorded = true;
        for (key, row) in &rows {
            if !partition.has_value(key, row)? {
                already_recorded = false;
                break;
            }
        }
        if already_recorded {
            return Ok(false);
        }
        let mut error = None;
        let changed = partition
            .store
            .upsert_many_if(rows, |_, current, next| {
                let Some(current) = current else { return true };
                if current.as_slice().iter().all(|value| value == next) {
                    return true;
                }

                error = Some(match next {
                    Row::Tag { .. } => CatalogError::ImmutableTag,
                    _ => CatalogError::Retired,
                });
                false
            })
            .await?;
        if let Some(error) = error {
            return Err(error);
        }
        Ok(changed)
    }

    /// Returns every digest bound to a version so a conflict never silently picks a winner.
    pub fn tag_targets(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
    ) -> Result<BTreeSet<Digest>> {
        let partition = self.partition(view)?;
        let key = RowType::Tag.key(&[repository.as_bytes(), tag.as_bytes()]);
        let rows = partition.values(&key)?;
        if rows
            .iter()
            .any(|row| matches!(row, Row::TagUnlinked { .. }) && row.key() == key)
        {
            return Ok(BTreeSet::new());
        }

        Ok(rows
            .into_iter()
            .filter_map(|row| match row {
                Row::Tag {
                    repository: name,
                    tag: version,
                    digest,
                } if name == repository && version == tag => Some(digest),
                _ => None,
            })
            .collect())
    }

    /// Removes a name while keeping the published digest available to existing references.
    pub(crate) async fn unlink_tag(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
    ) -> Result<bool> {
        mantissa_registry::validate_repository(repository)?;
        ManifestReference::Tag(tag).validate()?;
        let partition = self.partition(view)?;
        let marker = Row::TagUnlinked {
            repository: repository.to_owned(),
            tag: tag.to_owned(),
        };
        let key = marker.key();
        let mut already_unlinked = false;
        let changed = partition
            .store
            .update_value(&key, |current| {
                let rows = current?.as_slice();
                if rows.contains(&marker) {
                    already_unlinked = true;
                    return None;
                }
                if rows.iter().any(|row| row.key() == key) {
                    return Some(marker.clone());
                }

                None
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(changed || already_unlinked)
    }

    /// Resolves a version only when all observed bindings agree and the digest is published.
    pub fn resolve_tag(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>> {
        let Some(digest) = self.tag_digest(view, repository, tag)? else {
            return Ok(None);
        };
        if self.is_published(view, repository, digest)? {
            return Ok(Some(digest));
        }

        Ok(None)
    }

    /// Finds the tag's immutable digest before applying retirement rules for the caller.
    pub(crate) fn tag_digest(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
    ) -> Result<Option<Digest>> {
        let targets = self.tag_targets(view, repository, tag)?;
        if targets.len() > 1 {
            return Err(CatalogError::TagConflict);
        }

        Ok(targets.into_iter().next())
    }

    /// Checks whether an exact digest is available for a new submission.
    pub fn is_published(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<bool> {
        Ok(self.publication_state(view, repository, digest)? == Some(PublicationState::Published))
    }

    /// Gives deletion precedence over every publication and retirement for the same digest.
    pub(crate) fn publication_state(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<Option<PublicationState>> {
        let partition = self.partition(view)?;
        if partition.deletion(repository, digest)?.is_some() {
            return Ok(Some(PublicationState::Deleted));
        }

        let key = publication_key(repository, digest);
        let rows = partition.values(&key)?;
        let mut state = None;
        for row in rows {
            let Row::Publication {
                repository: name,
                digest: target,
                retired,
                ..
            } = row
            else {
                continue;
            };
            if name != repository || target != digest {
                continue;
            }
            if retired {
                return Ok(Some(PublicationState::Retiring));
            }

            state = Some(PublicationState::Published);
        }

        Ok(state)
    }

    /// Checks whether the decision reached the image holders before allowing file cleanup.
    pub(crate) fn deletion_replicated(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<bool> {
        Ok(self.partition(view)?.deletion(repository, digest)? == Some(true))
    }

    /// Reads the permanent decision without looking up ordinary publication state.
    pub(crate) fn digest_deleted(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<bool> {
        Ok(self
            .partition(view)?
            .deletion(repository, digest)?
            .is_some())
    }

    /// Includes deletion decisions in holder changes even when their files are already gone.
    pub(crate) fn repository_deletions(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> Result<BTreeMap<Digest, bool>> {
        let mut decisions = BTreeMap::new();
        for (key, register) in self.partition(view)?.rows(RowType::Deletion)? {
            for row in register.read_values() {
                let Row::Deletion {
                    repository: name,
                    digest,
                    replicated,
                } = &row
                else {
                    continue;
                };
                if name == repository && row.key() == key {
                    *decisions.entry(*digest).or_insert(false) |= replicated;
                }
            }
        }

        Ok(decisions)
    }

    /// Saves deletion under its own key so a stale publication cannot bring the image back.
    pub(crate) async fn record_deletion(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
        replicated: bool,
    ) -> Result<()> {
        let partition = self.partition(view)?;
        let row = Row::Deletion {
            repository: repository.to_owned(),
            digest,
            replicated,
        };
        let changed = partition
            .store
            .update_value(&row.key(), |current| {
                if let Some(current) = current {
                    for existing in current.as_slice() {
                        if existing == &row
                            || matches!(
                                existing,
                                Row::Deletion {
                                    replicated: true,
                                    ..
                                }
                            )
                        {
                            return None;
                        }
                    }
                }

                Some(row)
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(())
    }

    /// Keep a snapshot's master key through retirement. A durable deletion
    /// ends the need for the key even if an old publication arrives again.
    pub(crate) fn snapshot_key_ids(&self, view: ClusterViewId) -> Result<BTreeSet<Uuid>> {
        let partition = self.partition(view)?;
        let mut ids = BTreeSet::new();
        partition.visit_publications(RowType::Snapshot, |_, _, key| {
            if let Some(id) = key {
                ids.insert(id);
            }
        })?;

        Ok(ids)
    }

    /// Keep a retiring snapshot's key available until the last accepted
    /// child has finished using the digest and deletion is durable.
    pub async fn retire(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
        snapshot_key_id: Option<Uuid>,
    ) -> Result<bool> {
        let partition = self.partition(view)?;
        let row = Row::Publication {
            repository: repository.to_owned(),
            digest,
            retired: true,
            snapshot_key_id,
        };
        row.validate()?;

        let changed = partition
            .store
            .update_value(&row.key(), |current| {
                if current.is_some_and(|values| values.as_slice().contains(&row)) {
                    return None;
                }

                Some(row)
            })
            .await?;
        if changed {
            self.announce(view);
        }

        Ok(changed)
    }
}

impl GrantReader for RegistryCatalog {
    /// Finds a live grant in the active view without reading unrelated catalog rows.
    fn grant(&self, view: &str, id: Uuid) -> mantissa_registry::Result<Option<GrantRecord>> {
        let active = self.state.view.active_view();
        if view != active.to_string() {
            return Ok(None);
        }

        let grant = self.partition(active).and_then(|partition| {
            let key = RowType::Grant.key(&[id.as_bytes()]);
            let rows = partition.values(&key)?;
            Ok(select_grant(&key, rows).map(|(_, record)| record))
        });

        grant.map_err(|error| io::Error::other(error).into())
    }
}

impl Partition {
    /// Split preparation and key retention must agree on which digests still
    /// exist. A retiring image can serve existing children until deletion.
    fn visit_publications(
        &self,
        kind: RowType,
        mut visit: impl FnMut(String, Digest, Option<Uuid>),
    ) -> Result<()> {
        for (key, register) in self.rows(kind)? {
            for row in register.read_values() {
                if row.key() != key {
                    return Err(CatalogError::PlacementConflict);
                }

                let Row::Publication {
                    repository,
                    digest,
                    snapshot_key_id,
                    ..
                } = row
                else {
                    return Err(CatalogError::PlacementConflict);
                };

                if self.deletion(&repository, digest)?.is_none() {
                    visit(repository, digest, snapshot_key_id);
                }
            }
        }

        Ok(())
    }

    /// Reads deletion independently of the publication register and its tombstones.
    fn deletion(&self, repository: &str, digest: Digest) -> Result<Option<bool>> {
        let key = RowType::Deletion.key(&[repository.as_bytes(), digest.to_string().as_bytes()]);
        let mut replicated = None;
        for row in self.values(&key)? {
            let Row::Deletion {
                repository: name,
                digest: target,
                replicated: confirmed,
            } = row
            else {
                continue;
            };
            if name == repository && target == digest {
                replicated = Some(confirmed || replicated.unwrap_or(false));
            }
        }

        Ok(replicated)
    }

    /// Reads a single logical record and preserves concurrent values for the catalog policy.
    fn values(&self, key: &UuidKey) -> Result<Vec<Row>> {
        let register = self.store.get_reg(key)?;

        Ok(register
            .map(|register| register.read_values())
            .unwrap_or_default())
    }

    /// Checks a stable row before committing a repeated publication.
    fn has_value(&self, key: &UuidKey, row: &Row) -> Result<bool> {
        let values = self.values(key)?;
        Ok(!values.is_empty() && values.iter().all(|value| value == row))
    }

    /// Loads only the indexed key range for one catalog row type.
    fn rows(
        &self,
        kind: RowType,
    ) -> mantissa_store::Result<
        mantissa_store::mst_store::Registers<UuidKey, mantissa_store::mvreg::MvReg<Row, Uuid>>,
    > {
        self.store
            .load_regs_in_range(&kind.bound(0), &kind.bound(u8::MAX))
    }

    /// Retains every observed placement so repair can protect all confirmed holders.
    fn placements(&self, repository: &str) -> Result<BTreeSet<RepositoryPlacement>> {
        let key = RowType::Placement.key(&[repository.as_bytes()]);
        let rows = self.values(&key)?;

        Ok(rows
            .into_iter()
            .filter_map(|row| match row {
                Row::Placement {
                    repository: name,
                    placement,
                } if name == repository => Some(placement),
                _ => None,
            })
            .collect())
    }
}

impl RowType {
    /// Hashes the exact identity of a catalog row and reserves the first byte for range scans.
    fn key(self, parts: &[&[u8]]) -> UuidKey {
        let mut hash = Sha256::new();
        hash.update(b"mantissa registry catalog\0");
        hash.update([self as u8]);
        for part in parts {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }

        let digest = hash.finalize();
        let mut key = [self as u8; 16];
        key[1..].copy_from_slice(&digest[..15]);

        UuidKey::from(Uuid::from_bytes(key))
    }

    /// Builds one end of the Redb range for this row type.
    fn bound(self, fill: u8) -> UuidKey {
        let mut key = [fill; 16];
        key[0] = self as u8;

        UuidKey::from(Uuid::from_bytes(key))
    }
}

impl Row {
    /// Gives competing values the same logical key while keeping repository reads indexed.
    fn key(&self) -> UuidKey {
        match self {
            Self::Placement { repository, .. } => RowType::Placement.key(&[repository.as_bytes()]),
            Self::Tag {
                repository, tag, ..
            }
            | Self::TagUnlinked { repository, tag } => {
                RowType::Tag.key(&[repository.as_bytes(), tag.as_bytes()])
            }
            Self::Publication {
                repository, digest, ..
            } => publication_key(repository, *digest),
            Self::Deletion {
                repository, digest, ..
            } => RowType::Deletion.key(&[repository.as_bytes(), digest.to_string().as_bytes()]),
            Self::Grant { id, .. } => RowType::Grant.key(&[id.as_bytes()]),
            Self::Storage { node, .. } => RowType::Storage.key(&[node.as_bytes()]),
            Self::Durability { replicas } => RowType::Durability.key(&[&replicas.to_be_bytes()]),
            Self::Replacement {
                repository,
                replacement,
                ..
            } => RowType::Replacement.key(&[
                repository.as_bytes(),
                &replacement.previous.revision.to_be_bytes(),
            ]),
            Self::TransitionFreeze { operation, .. } => {
                RowType::TransitionFreeze.key(&[operation.as_bytes()])
            }
            Self::SplitPlacement {
                operation,
                target,
                repository,
                ..
            } => RowType::SplitPlacement.key(&[
                operation.as_bytes(),
                target.to_string().as_bytes(),
                repository.as_bytes(),
            ]),
            Self::SplitPrepared { operation, .. } => {
                RowType::SplitPrepared.key(&[operation.as_bytes()])
            }
            Self::GuestRelease(release) => {
                RowType::GuestRelease.key(&[release.digest.to_string().as_bytes()])
            }
            Self::GuestSelection { .. } => RowType::GuestSelection.key(&[]),
        }
    }

    /// Rejects malformed scope, repository names, and placements while decoding remote rows.
    fn validate(&self) -> Result<()> {
        match self {
            Self::Placement {
                repository,
                placement,
            }
            | Self::SplitPlacement {
                repository,
                placement,
                ..
            } => {
                mantissa_registry::validate_repository(repository)?;
                placement.validate()?;
            }
            Self::Tag {
                repository, tag, ..
            }
            | Self::TagUnlinked { repository, tag } => {
                mantissa_registry::validate_repository(repository)?;
                ManifestReference::Tag(tag).validate()?;
            }
            Self::Publication {
                repository,
                snapshot_key_id,
                ..
            } => {
                mantissa_registry::validate_repository(repository)?;
                if is_snapshot_repository(repository) != snapshot_key_id.is_some() {
                    return Err(
                        mantissa_registry::Error::State("invalid snapshot key reference").into(),
                    );
                }
            }
            Self::Deletion { repository, .. } => {
                mantissa_registry::validate_repository(repository)?
            }
            Self::Grant { record, .. } => record.spec.validate_scope()?,
            Self::Storage { .. } | Self::TransitionFreeze { .. } | Self::SplitPrepared { .. } => {}
            Self::GuestRelease(release) => release.validate()?,
            Self::GuestSelection { .. } => {}
            Self::Durability { replicas } => {
                if !(1..=placement::MAX_REPLICAS).contains(replicas) {
                    return Err(CatalogError::ReplicaCount);
                }
            }
            Self::Replacement {
                repository,
                replacement,
                ..
            } => {
                mantissa_registry::validate_repository(repository)?;
                replacement.validate()?;
            }
        }

        Ok(())
    }
}

impl StoreValueCodec for Row {
    /// Stores only typed release metadata and grant verifiers in MST registers.
    fn encode_store_value(&self) -> mantissa_store::Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(codec_error)
    }

    /// Checks incoming values before the register is admitted to the catalog.
    fn decode_store_value(bytes: &[u8]) -> mantissa_store::Result<Self> {
        if bytes.len() > 16 * 1024 {
            return Err(codec_error("registry catalog row exceeds its size limit"));
        }

        let row: Self = serde_json::from_slice(bytes).map_err(codec_error)?;
        row.validate().map_err(codec_error)?;

        Ok(row)
    }
}

/// Rejects conflicting verifiers or policy while making any matching revocation permanent.
fn select_grant(key: &UuidKey, rows: Vec<Row>) -> Option<(Uuid, GrantRecord)> {
    let mut selected: Option<(Uuid, GrantRecord)> = None;
    for row in rows {
        if row.key() != *key {
            return None;
        }
        let Row::Grant { id, record } = row else {
            return None;
        };
        match selected.as_mut() {
            Some((known_id, known)) => {
                if *known_id != id || !known.same_login(&record) {
                    return None;
                }

                known.revoked |= record.revoked;
            }
            None => selected = Some((id, record)),
        }
    }

    selected
}

/// Allows allocation to proceed only after the catalog agrees on one holder set.
fn single_placement(rows: BTreeSet<RepositoryPlacement>) -> Result<RepositoryPlacement> {
    if rows.len() > 1 {
        return Err(CatalogError::PlacementConflict);
    }

    rows.into_iter()
        .next()
        .ok_or(CatalogError::InsufficientHolders)
}

/// Keeps mode 0700 on the directory that holds all view-scoped grant verifiers.
fn create_catalog_directory(path: &Path) -> io::Result<()> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let metadata = std::fs::symlink_metadata(path)?;
            if !metadata.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "registry catalog path must be a directory",
                ));
            }

            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        }
        Err(error) => Err(error),
    }
}

/// Reports bad catalog metadata through the shared store error type.
fn codec_error(error: impl std::fmt::Display) -> Box<StoreError> {
    Box::new(StoreError::Other(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mantissa_store::gc::{GcBarrier, StoreGcPolicy};

    /// Replays a publication from an older peer after the ordinary tombstone has been pruned.
    #[tokio::test]
    async fn registry_deletion_outlives_publication_tombstone_and_restart() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database =
            Database::create(directory.path().join("state.redb")).map_err(io::Error::other)?;
        let old_database =
            Database::create(directory.path().join("old.redb")).map_err(io::Error::other)?;
        let view = ClusterViewId::legacy_default();
        let policy = RegistryStorageConfig::default();
        let node = Uuid::from_u128(1);
        let catalog =
            RegistryCatalog::new(&database, ClusterViewState::new(view), node, policy.clone())?;
        let old_catalog = RegistryCatalog::new(
            &old_database,
            ClusterViewState::new(view),
            Uuid::from_u128(2),
            policy.clone(),
        )?;
        let repository = "examples/retired";
        let shared_repository = "examples/shared";
        let digest = Digest::of(b"the same manifest in both repositories");
        old_catalog
            .record_publication(view, repository, Some("v1"), digest)
            .await?;
        catalog
            .record_publication(view, repository, Some("v1"), digest)
            .await?;
        catalog
            .record_publication(view, shared_repository, Some("v1"), digest)
            .await?;
        catalog.retire(view, repository, digest, None).await?;
        catalog
            .record_deletion(view, repository, digest, true)
            .await?;

        let partition = catalog.partition(view)?;
        let key = publication_key(repository, digest);
        let old_publication = old_catalog
            .partition(view)?
            .store
            .get_reg(&key)?
            .expect("old publication register");
        partition.store.remove(&key).await?;
        let report = partition
            .store
            .garbage_collect_tombstones(
                &StoreGcPolicy {
                    tombstone_batch_limit: 16,
                    ..StoreGcPolicy::default()
                },
                GcBarrier {
                    safe_observed_before_unix_ms: u64::MAX,
                    active_peer_count: 1,
                    root_schema_version: 1,
                },
                u64::MAX,
            )
            .await?;
        assert_eq!(
            report.tombstones_pruned, 1,
            "the normal publication tombstone is gone"
        );
        drop(partition);
        drop(catalog);

        let catalog = RegistryCatalog::new(&database, ClusterViewState::new(view), node, policy)?;
        let partition = catalog.partition(view)?;
        partition
            .store
            .apply_delta_chunk_update_mst(vec![(key, old_publication)], Vec::new())
            .await?;
        catalog
            .record_deletion(view, repository, digest, false)
            .await?;

        assert!(
            partition.store.get_reg(&key)?.is_some(),
            "the stale publication was replayed"
        );
        assert!(
            catalog.deletion_replicated(view, repository, digest)?,
            "retry must preserve permission to reclaim files"
        );
        assert_eq!(
            catalog.publication_state(view, repository, digest)?,
            Some(PublicationState::Deleted)
        );
        assert_eq!(catalog.resolve_tag(view, repository, "v1")?, None);
        assert!(matches!(
            catalog
                .record_publication(view, repository, None, digest)
                .await,
            Err(CatalogError::Retired)
        ));
        assert_eq!(
            catalog.resolve_tag(view, shared_repository, "v1")?,
            Some(digest)
        );

        Ok(())
    }

    /// Builds deterministic capacity input so placement tests can compare retries and restarts.
    fn candidates() -> Vec<StorageCandidate> {
        (1_u128..=5)
            .map(|index| StorageCandidate {
                node: Uuid::from_u128(index),
                available_bytes: if index == 5 { 10 } else { 100 },
                failure_domain: Some(format!("rack-{}", index.min(3))),
            })
            .collect()
    }

    /// Reopens a catalog with a different default and checks each repository's recorded count.
    #[tokio::test]
    async fn registry_placement_persists_its_replica_count() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database =
            Database::create(directory.path().join("state.redb")).map_err(io::Error::other)?;
        let view = ClusterViewId::legacy_default();
        let node = Uuid::from_u128(1);
        let policy = RegistryStorageConfig {
            replicas: 3,
            ..RegistryStorageConfig::default()
        };
        let catalog = RegistryCatalog::new(&database, ClusterViewState::new(view), node, policy)?;
        let mut candidates = candidates();

        let first = catalog
            .plan_placement(view, "apps/demo", 50, &candidates)
            .await?;
        assert_eq!(
            first.required_replicas, 3,
            "repository retains the configured count"
        );
        assert_eq!(
            first.holders.len(),
            3,
            "one holder per available failure domain"
        );
        assert!(
            !first.holders.contains(&Uuid::from_u128(5)),
            "node below headroom is excluded"
        );
        for holder in &first.holders {
            assert_eq!(
                catalog.repositories_for_holder(view, *holder)?,
                BTreeSet::from(["apps/demo".to_owned()]),
                "every holder is indexed for repair",
            );
        }
        drop(catalog);

        candidates.reverse();
        let catalog = RegistryCatalog::new(
            &database,
            ClusterViewState::new(view),
            node,
            RegistryStorageConfig::default(),
        )?;
        let persisted = catalog
            .plan_placement(view, "apps/demo", 50, &candidates)
            .await?;
        let next = catalog
            .plan_placement(view, "apps/next", 50, &candidates)
            .await?;

        assert_eq!(
            persisted, first,
            "changing defaults affects new repositories"
        );
        assert_eq!(
            next.required_replicas, 2,
            "new repositories use the new policy"
        );
        assert!(
            matches!(
                catalog
                    .plan_placement(view, "apps/larger", 101, &candidates)
                    .await,
                Err(CatalogError::InsufficientHolders)
            ),
            "allocation does not silently lower its replica count"
        );

        Ok(())
    }

    /// Selects the same holders with reordered input and prefers a separate failure domain.
    #[test]
    fn registry_placement_is_stable_and_spreads_repositories() -> Result<()> {
        let mut candidates = candidates();
        let mut pairs = BTreeSet::new();
        for version in 0..50 {
            let repository = format!("apps/repository-{version}");
            let placement = RepositoryPlacement::select(&repository, 2, 50, &candidates)?;
            candidates.reverse();
            let reordered = RepositoryPlacement::select(&repository, 2, 50, &candidates)?;

            assert_eq!(
                placement, reordered,
                "candidate order affects no assigned repository"
            );
            assert!(
                !placement.holders.contains(&Uuid::from_u128(3))
                    || !placement.holders.contains(&Uuid::from_u128(4)),
                "two copies can use independent failure domains",
            );
            pairs.insert(placement.holders);
        }

        assert!(
            pairs.len() > 1,
            "different repositories do not all share one pair"
        );
        Ok(())
    }

    /// Copies an existing verifier and checks that a later startup preserves its revocation.
    #[tokio::test]
    async fn registry_grant_import_is_durable_and_view_scoped() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let database =
            Database::create(directory.path().join("state.redb")).map_err(io::Error::other)?;
        let content = ContentStore::open(
            directory.path().join("content"),
            mantissa_registry::Limits::default(),
        )?;
        let view = ClusterViewId::legacy_default();
        let state = ClusterViewState::new(view);
        let catalog = RegistryCatalog::new(
            &database,
            state.clone(),
            Uuid::from_u128(1),
            RegistryStorageConfig::default(),
        )?;
        let spec = mantissa_registry::GrantSpec {
            repositories: BTreeSet::from(["apps/demo".into()]),
            actions: BTreeSet::from([mantissa_registry::Action::Pull]),
            expires_at: u64::MAX,
        };
        let (id, _) = content.create_grant(&view.to_string(), spec)?;
        let prior = content.grant(&view.to_string(), id)?;

        catalog.import_grants(&content).await?;
        assert_eq!(
            catalog.grant(&view.to_string(), id)?,
            prior,
            "import keeps the existing verifier"
        );
        assert!(
            content.grant_records(&view.to_string())?.is_empty(),
            "migration removes the prior grant row once the catalog commits it"
        );

        assert!(catalog.revoke_grant(id).await?);
        catalog.import_grants(&content).await?;
        assert!(
            catalog.list_grants()?[0].revoked,
            "restart import cannot undo revocation"
        );

        let target = ClusterViewId::new(view.cluster_id, view.epoch + 1);
        state.install(target, Default::default());
        assert!(
            catalog.grant(&view.to_string(), id)?.is_none(),
            "the old grant stops authorizing requests"
        );
        assert!(
            catalog.list_grants()?.is_empty(),
            "the target view starts with its own catalog"
        );
        assert!(
            matches!(catalog.sync_entry(view), Err(CatalogError::View)),
            "repair cannot reopen a retired view"
        );

        Ok(())
    }
}
