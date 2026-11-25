//! Incoming register merges and streamed delta sessions for peer synchronization.
//!
//! A session holds the store write lock across all chunks and final tree reconstruction.
//! This keeps other writers from installing a tree built from an incomplete stream.

use super::tombstones::{tombstone_index_key, tombstone_prune_frontier_key};
use super::{
    CrdtMstStore, Entry, Registers, RegistersAndTombs, Tombstones, into_store_error, now_unix_ms,
};
use crate::adapter::RegAdapter;
use crate::database::WriteTransaction;
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;
use std::{collections::HashSet, io};

/// Tuple of `(MST update rows, durable state changed)` returned by delta merge helpers.
type DeltaMergeResult<K, R> = (RegistersAndTombs<K, R>, bool);

/// Holds the store write lock while streamed chunks commit and their tree is rebuilt.
pub struct DeltaApplySession<'a, C, H, T>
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
    store: &'a CrdtMstStore<C, H, T>,
    finalize: FinalizeStrategy,
    _write_guard: tokio::sync::MutexGuard<'a, ()>,
}

impl<'a, C, H, T> DeltaApplySession<'a, C, H, T>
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
    /// Commits a chunk to Redb while deferring tree reconstruction until the stream finishes.
    pub fn apply_chunk(
        &self,
        regs: Registers<C::Key, C::Reg>,
        tombs: Tombstones<C::Key>,
    ) -> crate::Result<()> {
        self.store
            .apply_delta_chunk(regs, tombs)
            .map_err(into_store_error)
    }

    /// Completes the session using the selected tree reconstruction strategy.
    pub async fn commit(self) -> crate::Result<()> {
        match self.finalize {
            FinalizeStrategy::Rebuild => self.store.replace_mst_from_storage().await,
            FinalizeStrategy::NoOp => Ok(()),
        }
    }

    /// Chooses whether commit rebuilds immediately or leaves repair to the next tree access.
    pub fn with_finalize_strategy(mut self, s: FinalizeStrategy) -> Self {
        self.finalize = s;
        self
    }
}

/// Controls when a streamed session rebuilds the tree from its committed rows.
#[derive(Clone, Copy, Debug)]
pub enum FinalizeStrategy {
    /// Rebuild before releasing the session's store write lock.
    Rebuild,
    /// Leave the tree invalid so its next reader or writer rebuilds it before use.
    NoOp,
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
    /// Start a delta-apply session. Apply one or more chunks, then call `commit()`.
    ///
    /// The session holds the store write lock for its full lifetime because
    /// chunk application mutates Redb without updating the MST until commit.
    /// Without that gate, another writer could rebuild or patch the MST from an
    /// interleaved durable state and leave the anti-entropy root stale.
    pub async fn begin_delta_apply(&self) -> DeltaApplySession<'_, C, H, T> {
        let write_guard = self.write_lock.lock().await;
        DeltaApplySession {
            store: self,
            finalize: FinalizeStrategy::Rebuild,
            _write_guard: write_guard,
        }
    }

    /// Merge a remote register for key `k` into durable state and MST, clearing any local tombstone.
    pub async fn merge_register(&self, k: &C::Key, incoming: &C::Reg) -> crate::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let w = self.begin_write()?;
        let kb = Self::encode_key(k);
        let merged = {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            let current = match values.get(kb.as_slice()).map_err(into_store_error)? {
                Some(row) => Some(Self::decode_reg(row.value())?),
                None => None,
            };
            let merged = C::merge_regs(current, incoming.clone());
            values
                .insert(kb.as_slice(), Self::encode_reg(&merged)?.as_slice())
                .map_err(into_store_error)?;
            merged
        };

        {
            // Accepting a register means the key is live again locally, so any tombstone
            // metadata for the key has to be removed from both tombstone tables in the
            // same transaction that observed and merged the latest durable register.
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombstone_index = w
                .open_table(T::tombstone_index())
                .map_err(into_store_error)?;
            let existing = match tombs.get(kb.as_slice()).map_err(into_store_error)? {
                Some(row) => Some(Self::decode_tombstone(row.value())?),
                None => None,
            };

            if let Some(record) = existing {
                let index_key = tombstone_index_key(kb.as_slice(), &record);
                let _ = tombstone_index
                    .remove(index_key)
                    .map_err(into_store_error)?;
            }
            let _ = tombs.remove(kb.as_slice()).map_err(into_store_error)?;
        }
        self.commit_store_write(w, true)?;

        let mut t = self.mst.write().await;
        let snap = self.snapshot_reg_for_current_version(&merged);
        t.upsert(k.clone(), &Entry::Active(snap));
        self.record_indexed_changes();
        Ok(())
    }

    /// Apply one streamed delta chunk (register merges + tombstones) without updating the MST.
    ///
    /// This is used only by `DeltaApplySession`, which holds `write_lock`
    /// until `commit()` rebuilds the MST from disk. Callers that need one-shot
    /// delta application should use `apply_delta_chunk_update_mst()` instead.
    fn apply_delta_chunk(
        &self,
        regs: Registers<C::Key, C::Reg>,
        tombs: Tombstones<C::Key>,
    ) -> io::Result<()> {
        let _ = self.merge_and_commit_delta(regs, tombs, |_| Ok(()))?;

        Ok(())
    }

    /// Commits a delta and updates a complete tree incrementally, deferring repair of a stale tree.
    ///
    /// Incoming deletions must be able to remove damaged rows that would block a full rebuild.
    /// Indexed reads reconstruct a stale tree after these durable repairs have committed.
    pub async fn apply_delta_chunk_update_mst(
        &self,
        regs: Registers<C::Key, C::Reg>,
        tombs: Tombstones<C::Key>,
    ) -> io::Result<()> {
        self.apply_delta_chunk_checked(regs, tombs, |_| Ok(()))
            .await
    }

    /// Checks the caller's durable precondition before merging rows and tombstones in Redb.
    pub async fn apply_delta_chunk_checked(
        &self,
        regs: Registers<C::Key, C::Reg>,
        tombs: Tombstones<C::Key>,
        check: impl FnOnce(&WriteTransaction<'_>) -> io::Result<()>,
    ) -> io::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.recover_database().await?;
        let mst_was_current = self.mst_matches_storage();

        let ((merged_regs, merged_tombs), _) = self.merge_and_commit_delta(regs, tombs, check)?;

        if !mst_was_current {
            return Ok(());
        }

        // Tombstones must win if a chunk contains both a register and a deletion for one key.
        {
            let mut t = self.mst.write().await;
            for (k, reg) in &merged_regs {
                let snap = self.snapshot_reg_for_current_version(reg);
                t.upsert(k.clone(), &Entry::Active(snap));
            }
            for (k, tombstone) in merged_tombs {
                t.upsert(k.clone(), &Self::deleted_entry(&tombstone));
            }
            self.record_indexed_changes();
        }

        Ok(())
    }

    /// Merges and writes one inbound delta chunk against the latest durable rows.
    ///
    /// Delta application is a read-merge-write operation. The merge must happen
    /// inside the Redb write transaction, not in an earlier read transaction,
    /// otherwise a stale sync payload prepared before local MVReg compaction can
    /// commit after that compaction and overwrite the compacted register.
    fn merge_and_commit_delta(
        &self,
        regs: Registers<C::Key, C::Reg>,
        tombs: Tombstones<C::Key>,
        check: impl FnOnce(&WriteTransaction<'_>) -> io::Result<()>,
    ) -> io::Result<DeltaMergeResult<C::Key, C::Reg>> {
        let tomb_keys_in_chunk: HashSet<C::Key> = if self.preserve_local_tombs && !regs.is_empty() {
            tombs.iter().map(|(key, _)| key.clone()).collect()
        } else {
            HashSet::new()
        };
        let observed_at_unix_ms = now_unix_ms();
        let mut merged_regs = Vec::with_capacity(regs.len());
        let mut merged_tombs = Vec::with_capacity(tombs.len());
        let mut changed = false;

        let w = self.begin_write()?;
        check(&w)?;

        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            let mut tomb_table = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombstone_index = w
                .open_table(T::tombstone_index())
                .map_err(into_store_error)?;
            let meta = w.open_table(T::meta()).map_err(into_store_error)?;

            for (key, incoming) in regs {
                let key_bytes = Self::encode_key(&key);
                // For preserve-local-tomb domains, an inbound register cannot
                // clear a local tombstone unless this same chunk also carries the
                // tombstone for that key. The check is performed inside the write
                // transaction so a concurrent local delete cannot be missed.
                let skip_due_to_local_tomb =
                    self.preserve_local_tombs && !tomb_keys_in_chunk.contains(&key) && {
                        tomb_table
                            .get(key_bytes.as_slice())
                            .map_err(into_store_error)?
                            .is_some()
                    };

                if skip_due_to_local_tomb {
                    continue;
                }

                let current = match values.get(key_bytes.as_slice()).map_err(into_store_error)? {
                    Some(row) => {
                        let bytes = row.value().to_vec();
                        Some((Self::decode_reg(&bytes)?, bytes))
                    }
                    None => None,
                };
                let existing = match tomb_table
                    .get(key_bytes.as_slice())
                    .map_err(into_store_error)?
                {
                    Some(row) => Some(Self::decode_tombstone(row.value())?),
                    None => None,
                };

                let merged = C::merge_regs(current.as_ref().map(|(reg, _)| reg.clone()), incoming);
                let merged_bytes = Self::encode_reg(&merged)?;
                let register_unchanged = current
                    .as_ref()
                    .is_some_and(|(_, bytes)| bytes.as_slice() == merged_bytes.as_slice());
                if register_unchanged && existing.is_none() {
                    continue;
                }

                values
                    .insert(key_bytes.as_slice(), merged_bytes.as_slice())
                    .map_err(into_store_error)?;

                if let Some(record) = existing {
                    let index_key = tombstone_index_key(key_bytes.as_slice(), &record);
                    let _ = tombstone_index
                        .remove(index_key)
                        .map_err(into_store_error)?;
                }
                let _ = tomb_table
                    .remove(key_bytes.as_slice())
                    .map_err(into_store_error)?;

                changed = true;
                merged_regs.push((key, merged));
            }

            for (key, incoming) in tombs {
                let frontier_key = tombstone_prune_frontier_key(&incoming.origin_actor);
                let pruned_sequence = meta
                    .get(frontier_key.as_str())
                    .map_err(into_store_error)?
                    .map(|row| row.value())
                    .unwrap_or(0);

                // A tombstone at or below the per-origin prune frontier was already
                // deliberately forgotten by local GC. Dropping it here prevents an
                // old peer from reintroducing that delete marker during anti-entropy.
                if pruned_sequence > 0 && incoming.sequence <= pruned_sequence {
                    continue;
                }

                let key_bytes = Self::encode_key(&key);
                let current_tomb = match tomb_table
                    .get(key_bytes.as_slice())
                    .map_err(into_store_error)?
                {
                    Some(row) => Some(Self::decode_tombstone(row.value())?),
                    None => None,
                };
                let value_exists = values
                    .get(key_bytes.as_slice())
                    .map_err(into_store_error)?
                    .is_some();

                // Wire tombstones leave observed_at_unix_ms unset so each receiver
                // can measure retention from its own observation time. Existing local
                // tombstones keep their original timestamp when they win the merge.
                let incoming = Self::normalize_incoming_tombstone(incoming, observed_at_unix_ms);
                let next_tombstone = Self::merge_tombstone_records(current_tomb.clone(), incoming);

                let tombstone_unchanged = current_tomb.as_ref() == Some(&next_tombstone);
                if tombstone_unchanged && !value_exists {
                    continue;
                }

                if let Some(record) = current_tomb.filter(|_| !tombstone_unchanged) {
                    let index_key = tombstone_index_key(key_bytes.as_slice(), &record);
                    let _ = tombstone_index
                        .remove(index_key)
                        .map_err(into_store_error)?;
                }

                if !tombstone_unchanged {
                    tomb_table
                        .insert(
                            key_bytes.as_slice(),
                            Self::encode_tombstone(&next_tombstone)?.as_slice(),
                        )
                        .map_err(into_store_error)?;
                    let index_key = tombstone_index_key(key_bytes.as_slice(), &next_tombstone);
                    tombstone_index
                        .insert(index_key, next_tombstone.observed_at_unix_ms)
                        .map_err(into_store_error)?;
                }
                let _ = values
                    .remove(key_bytes.as_slice())
                    .map_err(into_store_error)?;

                changed = true;
                merged_tombs.push((key, next_tombstone));
            }
        }
        self.commit_store_write(w, changed)?;

        Ok(((merged_regs, merged_tombs), changed))
    }

    /// Repairs the tree after durable delta application so later sync reads see every chunk.
    pub async fn finalize_after_stream(&self) -> crate::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.replace_mst_from_storage().await
    }
}
