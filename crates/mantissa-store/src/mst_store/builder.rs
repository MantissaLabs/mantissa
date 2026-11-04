//! Store construction and the options that must remain consistent during tree rebuilds.

use super::{CrdtMstStore, DEFAULT_ROOT_SCHEMA_VERSION, Entry, into_store_error};
use crate::adapter::RegAdapter;
use crate::table_set::TableSet;
use merkle_search_tree::builder::Builder;
use merkle_search_tree::digest::Hasher as MstHasher;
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
        let _ = w
            .open_table(T::tombs_by_observed())
            .map_err(into_store_error)?;
        let _ = w.open_table(T::meta()).map_err(into_store_error)?;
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
            root_schema_version: AtomicU32::new(DEFAULT_ROOT_SCHEMA_VERSION),
            change_clock: AtomicU64::new(1),
            indexed_change_clock: AtomicU64::new(0),
            indexed_database_generation: AtomicU64::new(0),
            preserve_local_tombs: self.preserve_local_tombs,
            _tables: std::marker::PhantomData,
        })
    }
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
