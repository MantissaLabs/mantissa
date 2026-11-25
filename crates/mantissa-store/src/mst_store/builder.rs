//! Store construction and the options that must remain consistent during tree rebuilds.

use super::tombstones::{tombstone_index_key, tombstone_prune_frontier_key};
use super::{CrdtMstStore, DEFAULT_ROOT_SCHEMA_VERSION, Entry, into_store_error};
use crate::adapter::RegAdapter;
use crate::codec::decode_tombstone_row;
use crate::database::WriteTransaction;
use crate::table_set::TableSet;
use merkle_search_tree::builder::Builder;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::{ReadableTable, TableError};
use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64},
};
use tokio::sync::{Mutex, RwLock};

/// Configures the tree hasher and tombstone policy before opening a replicated domain.
pub struct StoreBuilder<C, H, T>
where
    C: RegAdapter,
    C::Key: AsRef<[u8]> + std::fmt::Debug,
    H: MstHasher<16, C::Key>
        + MstHasher<16, Entry<C::Snapshot>>
        + Default
        + Clone
        + Send
        + Sync
        + 'static,
    T: TableSet,
{
    db: Arc<crate::database::Database>,
    actor: C::Actor,
    hasher: Option<H>,
    preserve_local_tombs: bool,
    _tables: std::marker::PhantomData<T>,
}

impl<C, H, T> StoreBuilder<C, H, T>
where
    C: RegAdapter,
    C::Key: AsRef<[u8]> + std::fmt::Debug,
    H: MstHasher<16, C::Key>
        + MstHasher<16, Entry<C::Snapshot>>
        + Default
        + Clone
        + Send
        + Sync
        + 'static,
    T: TableSet,
{
    /// Selects the hasher used for both incremental tree updates and full rebuilds.
    pub fn with_hasher(mut self, h: H) -> Self {
        self.hasher = Some(h);
        self
    }

    /// Prevents an incoming register alone from clearing an existing local tombstone.
    ///
    /// Enable this only when the domain explicitly clears tombstones before recreating values.
    /// The default allows synchronization to repopulate locally deleted rows.
    pub fn with_preserve_local_tombs(mut self, enabled: bool) -> Self {
        self.preserve_local_tombs = enabled;
        self
    }

    /// Opens domain tables and leaves the MST to rebuild before its first read or mutation.
    pub fn build(self) -> crate::Result<CrdtMstStore<C, H, T>> {
        let w = self.db.begin_write().map_err(into_store_error)?;
        let _ = w.open_table(T::values()).map_err(into_store_error)?;
        let _ = w.open_table(T::tombs()).map_err(into_store_error)?;
        let _ = w.open_table(T::meta()).map_err(into_store_error)?;
        open_tombstone_index::<T>(&w)?;
        w.commit().map_err(into_store_error)?;

        let hasher = self.hasher.unwrap_or_default();
        let mst = Arc::new(RwLock::new(
            Builder::default().with_hasher(hasher.clone()).build(),
        ));
        Ok(CrdtMstStore {
            db: self.db,
            actor: self.actor,
            hasher,
            mst,
            write_lock: Mutex::new(()),
            next_tombstone_gc_origin: parking_lot::Mutex::default(),
            root_schema_version: AtomicU32::new(DEFAULT_ROOT_SCHEMA_VERSION),
            change_clock: AtomicU64::new(1),
            indexed_change_clock: AtomicU64::new(0),
            indexed_database_generation: AtomicU64::new(0),
            preserve_local_tombs: self.preserve_local_tombs,
            _tables: std::marker::PhantomData,
        })
    }
}

/// Replaces the old observation-time index with one that can enforce deletion order.
///
/// The primary rows and persisted prune cutoffs are the source of truth. Remove any
/// tombstones left behind under an already advertised cutoff before rebuilding the index.
fn open_tombstone_index<T: TableSet>(w: &WriteTransaction<'_>) -> crate::Result<()> {
    let definition = T::tombstone_index();
    match w.open_table(definition) {
        Ok(_) => return Ok(()),
        Err(TableError::TableTypeMismatch { .. }) => {}
        Err(error) => return Err(into_store_error(error)),
    }

    w.delete_table(definition).map_err(into_store_error)?;
    let mut index = w.open_table(definition).map_err(into_store_error)?;
    let meta = w.open_table(T::meta()).map_err(into_store_error)?;
    let mut tombstones = w.open_table(T::tombs()).map_err(into_store_error)?;
    let mut keys_covered_by_cutoff = Vec::new();
    for row in tombstones.iter().map_err(into_store_error)? {
        let (key, encoded) = row.map_err(into_store_error)?;
        let record = decode_tombstone_row(encoded.value())?;
        let frontier_key = tombstone_prune_frontier_key(&record.origin_actor);
        let covered_by_saved_cutoff = meta
            .get(frontier_key.as_str())
            .map_err(into_store_error)?
            .is_some_and(|frontier| record.sequence <= frontier.value());
        if covered_by_saved_cutoff {
            keys_covered_by_cutoff.push(key.value().to_vec());
            continue;
        }

        index
            .insert(
                tombstone_index_key(key.value(), &record),
                record.observed_at_unix_ms,
            )
            .map_err(into_store_error)?;
    }

    // Remove the covered rows once the iterator no longer borrows the table.
    for key in keys_covered_by_cutoff {
        tombstones
            .remove(key.as_slice())
            .map_err(into_store_error)?;
    }

    Ok(())
}

impl<C, H, T> CrdtMstStore<C, H, T>
where
    C: RegAdapter,
    C::Key: AsRef<[u8]> + std::fmt::Debug,
    H: MstHasher<16, C::Key>
        + MstHasher<16, Entry<C::Snapshot>>
        + Default
        + Clone
        + Send
        + Sync
        + 'static,
    T: TableSet,
{
    /// Configures a domain before its durable tables and Merkle tree are opened.
    pub fn builder(db: Arc<crate::database::Database>, actor: C::Actor) -> StoreBuilder<C, H, T> {
        StoreBuilder::<C, H, T> {
            db,
            actor,
            hasher: None,
            preserve_local_tombs: false,
            _tables: std::marker::PhantomData,
        }
    }

    /// Opens the domain tables with default hashing and lazy reconstruction of durable rows.
    pub fn open(db: Arc<crate::database::Database>, actor: C::Actor) -> crate::Result<Self> {
        Self::builder(db, actor).build()
    }
}
