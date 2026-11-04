//! Merkle tree repair, schema projections, and roots used to compare peer state.
//!
//! Tree reads repair incomplete writes before serving hashes. Store mutations and tree
//! replacement keep the same lock order so cancelled operations cannot leave stale roots.

use super::{CrdtMstStore, Entry, InMemoryMerkleSearchTree, Tombstones, into_store_error};
use crate::adapter::RegAdapter;
use crate::codec::TombstoneRecord;
use crate::error::Error;
use crate::table_set::TableSet;
use merkle_search_tree::builder::Builder;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;
use std::sync::atomic::Ordering;
use tokio::sync::{RwLockReadGuard, RwLockWriteGuard};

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
    /// Returns the semantic root-schema version represented by the in-memory MST.
    #[inline]
    pub(super) fn current_root_schema_version(&self) -> u32 {
        self.root_schema_version.load(Ordering::Acquire)
    }

    /// Builds one snapshot using the current in-memory MST's semantic version.
    #[inline]
    pub(super) fn snapshot_reg_for_current_version(&self, reg: &C::Reg) -> C::Snapshot {
        C::snapshot_reg_at_version(reg, self.current_root_schema_version())
    }

    /// Detects committed rows that the in-memory MST has not incorporated yet.
    pub(super) fn mst_matches_storage(&self) -> bool {
        !self.db.recovery_required()
            && self.indexed_database_generation.load(Ordering::Acquire) == self.db.generation()
            && self.indexed_change_clock.load(Ordering::Acquire)
                == self.change_clock.load(Ordering::Acquire)
    }

    /// Records the stored changes included in the MST while both write locks are held.
    pub(super) fn record_indexed_changes(&self) {
        self.indexed_change_clock
            .store(self.change_clock.load(Ordering::Acquire), Ordering::Release);
    }

    /// Rebuilds an MST that no longer matches stored rows before another write or sync read.
    ///
    /// The caller holds `write_lock`, including when repairing a cancelled write.
    pub(super) async fn ensure_mst_matches_storage(&self) -> crate::Result<()> {
        if !self.mst_matches_storage() {
            self.replace_mst_from_storage().await?;
        }
        self.check_mst_matches_storage()
    }

    /// Rejects an index whose database changed again while reconstruction was finishing.
    fn check_mst_matches_storage(&self) -> crate::Result<()> {
        if self.mst_matches_storage() {
            Ok(())
        } else {
            Err(Box::new(Error::Other(
                "state database changed during index reconstruction; retry the operation"
                    .to_string(),
            )))
        }
    }

    /// Locks a complete MST for range reads, rebuilding it from storage when stale.
    pub(super) async fn lock_mst_for_read(
        &self,
    ) -> crate::Result<RwLockReadGuard<'_, InMemoryMerkleSearchTree<C, H>>> {
        let tree = self.mst.read().await;
        if self.mst_matches_storage() {
            return Ok(tree);
        }
        // A writer holding the store write lock may be waiting for this tree lock.
        drop(tree);

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let tree = self.mst.read().await;
        self.check_mst_matches_storage()?;
        Ok(tree)
    }

    /// Locks a complete MST for root and page-summary reads that update cached hashes.
    pub(super) async fn lock_mst_for_write(
        &self,
    ) -> crate::Result<RwLockWriteGuard<'_, InMemoryMerkleSearchTree<C, H>>> {
        let tree = self.mst.write().await;
        if self.mst_matches_storage() {
            return Ok(tree);
        }
        // A writer holding the store write lock may be waiting for this tree lock.
        drop(tree);

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let tree = self.mst.write().await;
        self.check_mst_matches_storage()?;
        Ok(tree)
    }

    /// Builds a replacement MST from durable rows for startup recovery and schema changes.
    ///
    /// Read errors must abort the rebuild so a partial scan cannot replace the current tree.
    /// The snapshot's database generation prevents delayed installation from hiding recovery.
    pub(super) fn build_mst_from_storage(
        &self,
        root_schema_version: u32,
    ) -> crate::Result<(InMemoryMerkleSearchTree<C, H>, u64)> {
        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tombs = r.open_table(T::tombs()).map_err(into_store_error)?;

        // Values and tombstones live in separate Redb tables. Rebuild each side
        // independently, sort by logical key, then insert into the fresh MST so
        // startup recovery is deterministic regardless of table iteration order.
        let mut actives: Vec<(C::Key, C::Snapshot)> = {
            let mut out = Vec::new();
            for row in values.iter().map_err(into_store_error)? {
                let (k_guard, v_guard) = row.map_err(into_store_error)?;
                let key = Self::decode_key(k_guard.value())?;
                let reg = Self::decode_reg(v_guard.value())?;
                out.push((key, C::snapshot_reg_at_version(&reg, root_schema_version)));
            }
            out
        };
        actives.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));

        // The primary tombstone table carries full metadata. Only the sequence
        // and origin actor participate in the MST leaf hash. The observed-at
        // timestamp is kept out of roots because it is node-local GC state.
        let mut tomb_list: Tombstones<C::Key> = {
            let mut out = Vec::new();
            for row in tombs.iter().map_err(into_store_error)? {
                let (k_guard, tomb_guard) = row.map_err(into_store_error)?;
                out.push((
                    Self::decode_key(k_guard.value())?,
                    Self::decode_tombstone(tomb_guard.value())?,
                ));
            }
            out
        };
        tomb_list.sort_by(|(ka, _), (kb, _)| ka.cmp(kb));

        let mut tree = Builder::default().with_hasher(self.hasher.clone()).build();
        for (k, snap) in actives {
            tree.upsert(k, &Entry::Active(snap));
        }
        for (k, tombstone) in tomb_list {
            tree.upsert(k, &Self::deleted_entry(&tombstone));
        }

        Ok((tree, r.database_generation()))
    }

    /// Rebuilds the in-memory MST from durable registers and tombstones.
    ///
    /// This private helper assumes the caller already holds `write_lock`.
    /// Keeping it separate lets write paths rebuild after their Redb commit
    /// without re-entering the same async mutex.
    pub(super) async fn replace_mst_from_storage(&self) -> crate::Result<()> {
        self.replace_mst_for_schema(self.current_root_schema_version())
            .await
    }

    /// Repairs the tree from durable rows while excluding concurrent store writes.
    pub async fn rebuild_mst_from_disk(&self) -> crate::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.replace_mst_from_storage().await
    }

    /// Rebuilds the in-memory MST for one semantic root schema version.
    ///
    /// This private helper assumes the caller already holds `write_lock`.
    /// It updates the schema marker only after the replacement tree has been
    /// built, so concurrent writers cannot project new leaves into the wrong
    /// in-memory root. A failed rebuild leaves the index invalid until repair succeeds.
    async fn replace_mst_for_schema(&self, root_schema_version: u32) -> crate::Result<()> {
        self.indexed_change_clock.store(0, Ordering::Release);
        self.db.recover().await.map_err(into_store_error)?;
        let (tree, database_generation) = self.build_mst_from_storage(root_schema_version)?;
        let mut current = self.mst.write().await;
        *current = tree;
        self.root_schema_version
            .store(root_schema_version, Ordering::Release);
        self.indexed_database_generation
            .store(database_generation, Ordering::Release);
        self.record_indexed_changes();
        Ok(())
    }

    /// Rebuilds the in-memory MST using the requested semantic root-schema version.
    pub async fn rebuild_mst_from_disk_at_version(
        &self,
        root_schema_version: u32,
    ) -> crate::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.replace_mst_for_schema(root_schema_version).await
    }

    /// Installs a complete caller-supplied snapshot as the store's anti-entropy index.
    pub async fn rebuild_mst<Ia, It>(&self, actives: Ia, tombs: It)
    where
        Ia: IntoIterator<Item = (C::Key, C::Snapshot)>,
        It: IntoIterator<Item = (C::Key, TombstoneRecord)>,
    {
        let _write_guard = self.write_lock.lock().await;
        let database_generation = self.db.generation();
        self.indexed_change_clock.store(0, Ordering::Release);
        let mut t = Builder::default().with_hasher(self.hasher.clone()).build();
        for (k, s) in actives {
            t.upsert(k, &Entry::Active(s));
        }
        for (k, tombstone) in tombs {
            t.upsert(k, &Self::deleted_entry(&tombstone));
        }
        let mut current = self.mst.write().await;
        *current = t;
        self.indexed_database_generation
            .store(database_generation, Ordering::Release);
        self.record_indexed_changes();
    }

    /// Returns the peer-comparison root only after any incomplete MST update has been repaired.
    pub async fn root_hex(&self) -> crate::Result<String> {
        let mut tree = self.lock_mst_for_write().await?;
        Ok(tree.root_hash().to_string())
    }

    /// Returns a sync root from a complete MST, propagating storage errors during repair.
    pub async fn root_digest(&self) -> crate::Result<[u8; 16]> {
        let mut t = self.lock_mst_for_write().await?;
        let d = t.root_hash();
        let mut out = [0u8; 16];
        out.copy_from_slice(d.as_ref());
        Ok(out)
    }

    /// Serves a negotiated sync schema without changing the cached tree's projection.
    pub async fn root_digest_at_version(
        &self,
        root_schema_version: u32,
    ) -> crate::Result<[u8; 16]> {
        let mut current = self.lock_mst_for_write().await?;
        let mut projected;
        let tree = if root_schema_version == self.current_root_schema_version() {
            &mut *current
        } else {
            (projected, _) = self.build_mst_from_storage(root_schema_version)?;
            &mut projected
        };
        let digest = tree.root_hash();
        let mut out = [0u8; 16];
        out.copy_from_slice(digest.as_ref());
        Ok(out)
    }
}
