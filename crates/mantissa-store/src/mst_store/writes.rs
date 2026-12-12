//! Local register mutations and deletions, committed before their Merkle tree updates.

use super::tombstones::tombstone_index_key;
use super::{CrdtMstStore, Entry, into_store_error};
use crate::adapter::RegAdapter;
use crate::database::WriteTransaction;
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;
use std::collections::HashMap;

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
    /// Writes one value through the domain adapter and updates its Merkle tree entry.
    pub async fn upsert(&self, k: &C::Key, v: C::Value) -> crate::Result<()> {
        let _ = self.update_value(k, |_| Some(v)).await?;
        Ok(())
    }

    /// Atomically derives and writes a value from the latest durable register snapshot.
    ///
    /// Domain stores use this for read-modify-write operations whose fields must survive
    /// concurrent local writes and inbound delta application under the shared store write lock.
    /// Returning `None` leaves the row and its MST root unchanged.
    pub async fn update_value<F>(&self, k: &C::Key, update: F) -> crate::Result<bool>
    where
        F: FnOnce(Option<&C::Snapshot>) -> Option<C::Value>,
    {
        self.update_value_checked(k, update, |_| Ok(())).await
    }

    /// Checks the caller's durable precondition in the transaction that saves the update.
    pub async fn update_value_checked<F>(
        &self,
        k: &C::Key,
        update: F,
        check: impl FnOnce(&WriteTransaction<'_>) -> std::io::Result<()>,
    ) -> crate::Result<bool>
    where
        F: FnOnce(Option<&C::Snapshot>) -> Option<C::Value>,
    {
        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let new_reg = {
            let w = self.begin_write()?;
            check(&w).map_err(into_store_error)?;

            let kb = Self::encode_key(k);
            let new_reg = {
                let mut values = w.open_table(T::values()).map_err(into_store_error)?;
                let current = match values.get(kb.as_slice()).map_err(into_store_error)? {
                    Some(row) => Some(Self::decode_reg(row.value())?),
                    None => None,
                };
                let snapshot = current.as_ref().map(C::snapshot_reg);
                let Some(value) = update(snapshot.as_ref()) else {
                    return Ok(false);
                };
                let new_reg = C::upsert_reg(current, &self.actor, value);
                values
                    .insert(kb.as_slice(), Self::encode_reg(&new_reg)?.as_slice())
                    .map_err(into_store_error)?;
                new_reg
            };

            {
                // A value row makes any existing tombstone obsolete for this key. Clear both
                // tombstone tables inside the same write transaction that observed the latest
                // register so a stale read cannot overwrite a concurrent local update.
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
            new_reg
        };

        // Publish the indexed generation only after applying the committed register.
        // If cancelled while waiting for this lock, readers rebuild the MST from disk.
        let mut t = self.mst.write().await;
        let snap = self.snapshot_reg_for_current_version(&new_reg);
        t.upsert(k.clone(), &Entry::Active(snap));

        self.record_indexed_changes();

        Ok(true)
    }

    /// Inserts or updates a batch of key/value pairs in a single durable transaction.
    ///
    /// The last value for a duplicated key in the provided iterator wins.
    pub async fn upsert_many<I>(&self, entries: I) -> crate::Result<()>
    where
        I: IntoIterator<Item = (C::Key, C::Value)>,
    {
        let _ = self.upsert_many_if(entries, |_, _, _| true).await?;
        Ok(())
    }

    /// Writes a whole batch only when every entry passes a check against its latest value.
    ///
    /// Returning `false` from `should_write` rejects the whole batch. No row or MST root changes.
    pub async fn upsert_many_if<I, F>(&self, entries: I, should_write: F) -> crate::Result<bool>
    where
        I: IntoIterator<Item = (C::Key, C::Value)>,
        F: FnMut(&C::Key, Option<&C::Snapshot>, &C::Value) -> bool,
    {
        self.upsert_many_if_checked(entries, should_write, |_| Ok(()))
            .await
    }

    /// Checks a durable precondition once before applying any row in an all-or-nothing batch.
    pub async fn upsert_many_if_checked<I, F>(
        &self,
        entries: I,
        mut should_write: F,
        check: impl FnOnce(&WriteTransaction<'_>) -> std::io::Result<()>,
    ) -> crate::Result<bool>
    where
        I: IntoIterator<Item = (C::Key, C::Value)>,
        F: FnMut(&C::Key, Option<&C::Snapshot>, &C::Value) -> bool,
    {
        let mut requested: HashMap<C::Key, C::Value> = HashMap::new();
        for (key, value) in entries {
            requested.insert(key, value);
        }
        if requested.is_empty() {
            return Ok(true);
        }

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let mut merged: Vec<(C::Key, C::Reg)> = Vec::with_capacity(requested.len());
        {
            let w = self.begin_write()?;
            check(&w).map_err(into_store_error)?;

            {
                let mut values = w.open_table(T::values()).map_err(into_store_error)?;
                let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
                let mut tombstone_index = w
                    .open_table(T::tombstone_index())
                    .map_err(into_store_error)?;
                for (key, value) in requested {
                    let kb = Self::encode_key(&key);
                    let current = match values.get(kb.as_slice()).map_err(into_store_error)? {
                        Some(row) => Some(Self::decode_reg(row.value())?),
                        None => None,
                    };
                    let snapshot = current.as_ref().map(C::snapshot_reg);
                    if !should_write(&key, snapshot.as_ref(), &value) {
                        return Ok(false);
                    }
                    let reg = C::upsert_reg(current, &self.actor, value);
                    values
                        .insert(kb.as_slice(), Self::encode_reg(&reg)?.as_slice())
                        .map_err(into_store_error)?;

                    // Batch upserts have the same tombstone-clearing semantics as a
                    // single upsert. The merge happens in this write transaction so
                    // each key observes the latest durable register before writing.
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
                    merged.push((key, reg));
                }
            }
            self.commit_store_write(w, true)?;
        }

        let mut tree = self.mst.write().await;
        for (key, reg) in &merged {
            let snap = self.snapshot_reg_for_current_version(reg);
            tree.upsert(key.clone(), &Entry::Active(snap));
        }

        self.record_indexed_changes();
        Ok(true)
    }

    /// Deletes a value and records a monotonic tombstone so the deletion reaches peers.
    ///
    /// A stale tree is repaired by indexed reads so cleanup can remove unreadable registers first.
    pub async fn remove(&self, k: &C::Key) -> crate::Result<u64> {
        self.remove_checked(k, |_| Ok(())).await
    }

    /// Checks the caller's durable precondition before saving or reusing a tombstone.
    pub async fn remove_checked(
        &self,
        k: &C::Key,
        check: impl FnOnce(&WriteTransaction<'_>) -> std::io::Result<()>,
    ) -> crate::Result<u64> {
        let _write_guard = self.write_lock.lock().await;
        self.recover_database().await?;
        let mst_was_current = self.mst_matches_storage();

        // Delete operations are idempotent per key. Re-removing an already deleted
        // key must keep the original tombstone metadata so peers do not observe a
        // fresh delete generation every time a caller retries.
        let (already_tombstoned, needs_value_drop) = {
            let r = self.begin_read()?;
            let tombstones = r.open_table(T::tombs()).map_err(into_store_error)?;
            let values = r.open_table(T::values()).map_err(into_store_error)?;

            let kb = Self::encode_key(k);
            let tombstone = match tombstones.get(kb.as_slice()).map_err(into_store_error)? {
                Some(row) => Some(Self::decode_tombstone(row.value())?),
                None => None,
            };
            let value_exists = values
                .get(kb.as_slice())
                .map_err(into_store_error)?
                .is_some();

            (tombstone, value_exists)
        };

        if let Some(tombstone) = already_tombstoned {
            // Retried deletion must keep the stored tombstone sequence in the tree.
            let w = self.begin_write()?;
            check(&w).map_err(into_store_error)?;
            if needs_value_drop {
                let mut values = w.open_table(T::values()).map_err(into_store_error)?;
                let _ = values
                    .remove(Self::encode_key(k).as_slice())
                    .map_err(into_store_error)?;
            }
            self.commit_store_write(w, true)?;

            if mst_was_current {
                let mut t = self.mst.write().await;
                t.upsert(k.clone(), &Self::deleted_entry(&tombstone));
                self.record_indexed_changes();
            }
            return Ok(tombstone.sequence);
        }

        // No tombstone yet: allocate a new actor-local sequence and persist.
        //
        // `tomb_seq` is local to this store actor. It is paired with origin_actor
        // in TombstoneRecord so later GC/prune logic can reason about exactly
        // which actor generated a delete marker.
        let w = self.begin_write()?;
        check(&w).map_err(into_store_error)?;

        let sequence = {
            let mut meta = w.open_table(T::meta()).map_err(into_store_error)?;
            let next = match meta.get("tomb_seq").map_err(into_store_error)? {
                Some(g) => g.value().saturating_add(1),
                None => 1,
            };
            meta.insert("tomb_seq", &next).map_err(into_store_error)?;
            next
        };

        let tombstone = self.local_tombstone(sequence);
        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            let _ = values
                .remove(Self::encode_key(k).as_slice())
                .map_err(into_store_error)?;
        }
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombstone_index = w
                .open_table(T::tombstone_index())
                .map_err(into_store_error)?;
            let kb = Self::encode_key(k);

            // The primary row is what sync, rebuild, and range export read.
            tombs
                .insert(
                    kb.as_slice(),
                    Self::encode_tombstone(&tombstone)?.as_slice(),
                )
                .map_err(into_store_error)?;

            let index_key = tombstone_index_key(kb.as_slice(), &tombstone);

            tombstone_index
                .insert(index_key, tombstone.observed_at_unix_ms)
                .map_err(into_store_error)?;
        }
        self.commit_store_write(w, true)?;

        // A partial tree cannot be made current by updating only the deleted key.
        // Keep it invalid so indexed reads rebuild from the surviving durable rows.
        if mst_was_current {
            let mut t = self.mst.write().await;
            t.upsert(k.clone(), &Self::deleted_entry(&tombstone));
            self.record_indexed_changes();
        }
        Ok(sequence)
    }

    /// Drop selected live replicas in one transaction during a split. The write
    /// lock keeps each selection valid until commit. Leave existing tombstones
    /// intact and let the next indexed read rebuild the tree from durable rows.
    pub async fn purge_local_where(
        &self,
        remove: impl Fn(&C::Snapshot) -> bool,
    ) -> crate::Result<Vec<C::Key>> {
        let _write_guard = self.write_lock.lock().await;
        self.recover_database().await?;

        let mut keys = Vec::new();
        self.for_each_snapshot(|key, snapshot| {
            if remove(&snapshot) {
                keys.push(key);
            }
        })?;

        if keys.is_empty() {
            return Ok(keys);
        }

        let w = self.begin_write()?;
        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            for key in &keys {
                values
                    .remove(Self::encode_key(key).as_slice())
                    .map_err(into_store_error)?;
            }
        }
        self.commit_store_write(w, true)?;

        Ok(keys)
    }

    /// Forgets a key locally without publishing a deletion, allowing peers to restore its value.
    ///
    /// Tree reconstruction is deferred until its next indexed read. Cleanup can therefore
    /// remove several damaged rows before attempting to decode all surviving records.
    pub async fn purge_local(&self, k: &C::Key) -> crate::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.recover_database().await?;
        let w = self.begin_write()?;
        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            let _ = values
                .remove(Self::encode_key(k).as_slice())
                .map_err(into_store_error)?;
        }
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombstone_index = w
                .open_table(T::tombstone_index())
                .map_err(into_store_error)?;
            let kb = Self::encode_key(k);

            // Purge is not a replicated delete. It removes local state so the
            // next anti-entropy pass can repopulate the key. That means both
            // the primary tombstone and the tombstone index must be removed locally.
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
        Ok(())
    }
}
