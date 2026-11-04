//! Tombstone metadata, deletion merges, and the prune frontiers exchanged between peers.
//!
//! Every deletion updates both the primary tombstone table and its observed-time index
//! in one transaction. Prune frontiers prevent forgotten deletions from returning in sync.

use super::{CrdtMstStore, Entry, TombstonePruneFrontiers, into_store_error, now_unix_ms};
use crate::adapter::RegAdapter;
use crate::codec::TombstoneRecord;
use crate::error::Error;
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::{ReadableTable, Table};
use std::{collections::HashMap, io};

/// Prefix for per-origin tombstone prune frontier entries in the metadata table.
const TOMB_PRUNED_META_PREFIX: &str = "tomb_pruned/";

/// Builds the age-index key for one tombstone row.
///
/// Big-endian time keeps Redb range scans in chronological order. The raw key suffix makes
/// the index unique even when many tombstones are observed in the same millisecond.
pub(super) fn tombstone_observed_index_key(key_bytes: &[u8], record: &TombstoneRecord) -> Vec<u8> {
    let mut out = Vec::with_capacity(std::mem::size_of::<u64>() + key_bytes.len());
    out.extend_from_slice(&record.observed_at_unix_ms.to_be_bytes());
    out.extend_from_slice(key_bytes);
    out
}

/// Recovers observation time and the primary row key when garbage collection scans the index.
pub(super) fn decode_tombstone_observed_index_key(index_key: &[u8]) -> crate::Result<(u64, &[u8])> {
    let timestamp_width = std::mem::size_of::<u64>();
    if index_key.len() < timestamp_width {
        return Err(Box::new(Error::Other(format!(
            "tombstone observed index key is too short: {} bytes",
            index_key.len()
        ))));
    }

    let mut timestamp = [0u8; 8];
    timestamp.copy_from_slice(&index_key[..timestamp_width]);
    Ok((u64::from_be_bytes(timestamp), &index_key[timestamp_width..]))
}

/// Builds the metadata key for one origin actor's tombstone prune frontier.
///
/// The frontier records the highest origin-local tombstone sequence this node has
/// deliberately forgotten. Future inbound tombstones at or below that sequence can be
/// ignored because accepting them would recreate delete markers already removed safely.
pub(super) fn tombstone_prune_frontier_key(origin_actor: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let mut key = String::with_capacity(TOMB_PRUNED_META_PREFIX.len() + origin_actor.len() * 2);
    key.push_str(TOMB_PRUNED_META_PREFIX);
    for byte in origin_actor {
        key.push(char::from(HEX[(byte >> 4) as usize]));
        key.push(char::from(HEX[(byte & 0x0f) as usize]));
    }
    key
}

/// Validates a hexadecimal actor digit before a stored prune frontier can be reused.
fn decode_actor_hex_nibble(raw: u8) -> crate::Result<u8> {
    match raw {
        b'0'..=b'9' => Ok(raw - b'0'),
        b'a'..=b'f' => Ok(raw - b'a' + 10),
        b'A'..=b'F' => Ok(raw - b'A' + 10),
        _ => Err(Box::new(Error::Other(format!(
            "invalid tombstone prune frontier actor hex byte: {raw}"
        )))),
    }
}

/// Decodes the actor in a prune-frontier metadata key while skipping unrelated metadata.
fn decode_tombstone_prune_frontier_actor(meta_key: &str) -> crate::Result<Option<Vec<u8>>> {
    let Some(encoded_actor) = meta_key.strip_prefix(TOMB_PRUNED_META_PREFIX) else {
        return Ok(None);
    };
    if encoded_actor.len() % 2 != 0 {
        return Err(Box::new(Error::Other(format!(
            "invalid tombstone prune frontier actor length: {}",
            encoded_actor.len()
        ))));
    }

    let mut actor = Vec::with_capacity(encoded_actor.len() / 2);
    for pair in encoded_actor.as_bytes().as_chunks::<2>().0 {
        let high = decode_actor_hex_nibble(pair[0])?;
        let low = decode_actor_hex_nibble(pair[1])?;
        actor.push((high << 4) | low);
    }
    Ok(Some(actor))
}

/// Advances one prune frontier inside an existing Redb write transaction.
pub(super) fn advance_tombstone_prune_frontier_in_meta(
    meta: &mut Table<'_, &'static str, u64>,
    origin_actor: &[u8],
    sequence: u64,
) -> crate::Result<()> {
    if sequence == 0 {
        return Ok(());
    }

    let frontier_key = tombstone_prune_frontier_key(origin_actor);
    let current = meta
        .get(frontier_key.as_str())
        .map_err(into_store_error)?
        .map(|row| row.value())
        .unwrap_or(0);

    if sequence > current {
        meta.insert(frontier_key.as_str(), &sequence)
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
    /// Returns the highest tombstone sequence deliberately forgotten for an origin actor.
    ///
    /// GC advances this frontier after it has purged durable tombstones from one
    /// origin. Future inbound tombstones at or below the frontier are stale and
    /// must not recreate the deleted rows.
    pub fn tombstone_prune_frontier(&self, origin_actor: &[u8]) -> crate::Result<u64> {
        let r = self.begin_read()?;
        let meta = r.open_table(T::meta()).map_err(into_store_error)?;
        let frontier_key = tombstone_prune_frontier_key(origin_actor);
        Ok(meta
            .get(frontier_key.as_str())
            .map_err(into_store_error)?
            .map(|row| row.value())
            .unwrap_or(0))
    }

    /// Loads all durable tombstone prune frontiers for sync with slower peers.
    pub fn load_tombstone_prune_frontiers(&self) -> crate::Result<TombstonePruneFrontiers> {
        let r = self.begin_read()?;
        let meta = r.open_table(T::meta()).map_err(into_store_error)?;
        let mut frontiers = Vec::new();
        for row in meta.iter().map_err(into_store_error)? {
            let (key, sequence) = row.map_err(into_store_error)?;
            let Some(origin_actor) = decode_tombstone_prune_frontier_actor(key.value())? else {
                continue;
            };
            let sequence = sequence.value();
            if sequence > 0 {
                frontiers.push((origin_actor, sequence));
            }
        }
        Ok(frontiers)
    }

    /// Applies peer prune frontiers and drops local tombstones proven obsolete by them.
    ///
    /// A peer only advertises a frontier after its own barrier allowed pruning, so adopting
    /// that frontier lets nodes that missed the equal-root pruning window catch up without
    /// reintroducing already-forgotten delete markers.
    pub async fn apply_tombstone_prune_frontiers(
        &self,
        frontiers: TombstonePruneFrontiers,
    ) -> crate::Result<usize> {
        let mut frontier_by_origin: HashMap<Vec<u8>, u64> = HashMap::new();
        for (origin_actor, sequence) in frontiers {
            if sequence == 0 {
                continue;
            }
            frontier_by_origin
                .entry(origin_actor)
                .and_modify(|current| *current = (*current).max(sequence))
                .or_insert(sequence);
        }
        if frontier_by_origin.is_empty() {
            return Ok(0);
        }

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;

        // Advancing a frontier and deleting the tombstones it covers are committed
        // together. New tombstones at or below a stored frontier are also rejected.
        // An equal or older received frontier therefore cannot delete anything.
        for (origin_actor, local_sequence) in self.load_tombstone_prune_frontiers()? {
            if frontier_by_origin
                .get(&origin_actor)
                .is_some_and(|received_sequence| *received_sequence <= local_sequence)
            {
                frontier_by_origin.remove(&origin_actor);
            }
        }
        if frontier_by_origin.is_empty() {
            return Ok(0);
        }

        let candidates = {
            let r = self.begin_read()?;
            let tombs = r.open_table(T::tombs()).map_err(into_store_error)?;
            let mut candidates = Vec::new();
            for row in tombs.iter().map_err(into_store_error)? {
                let (key, tombstone) = row.map_err(into_store_error)?;
                let record = Self::decode_tombstone(tombstone.value())?;
                if frontier_by_origin
                    .get(&record.origin_actor)
                    .is_some_and(|frontier| record.sequence <= *frontier)
                {
                    candidates.push(key.value().to_vec());
                }
            }
            candidates
        };

        let w = self.begin_write()?;
        let mut pruned = 0usize;
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombs_by_observed = w
                .open_table(T::tombs_by_observed())
                .map_err(into_store_error)?;
            let mut meta = w.open_table(T::meta()).map_err(into_store_error)?;

            for key_bytes in &candidates {
                let record = {
                    let Some(row) = tombs.get(key_bytes.as_slice()).map_err(into_store_error)?
                    else {
                        continue;
                    };
                    Self::decode_tombstone(row.value())?
                };
                let should_prune = frontier_by_origin
                    .get(&record.origin_actor)
                    .is_some_and(|frontier| record.sequence <= *frontier);
                if !should_prune {
                    continue;
                }

                let index_key = tombstone_observed_index_key(key_bytes.as_slice(), &record);
                let _ = tombs
                    .remove(key_bytes.as_slice())
                    .map_err(into_store_error)?;
                let _ = tombs_by_observed
                    .remove(index_key.as_slice())
                    .map_err(into_store_error)?;
                pruned = pruned.saturating_add(1);
            }

            for (origin_actor, sequence) in &frontier_by_origin {
                advance_tombstone_prune_frontier_in_meta(&mut meta, origin_actor, *sequence)?;
            }
        }
        self.commit_store_write(w, pruned > 0)?;

        if pruned > 0 {
            self.replace_mst_from_storage().await?;
        }

        Ok(pruned)
    }

    /// Advances the tombstone prune frontier for one origin actor.
    ///
    /// The frontier is monotonic because lowering it could let an older delete
    /// marker re-enter the store after GC already decided that sequence was safe
    /// to forget.
    pub fn advance_tombstone_prune_frontier(
        &self,
        origin_actor: &[u8],
        sequence: u64,
    ) -> crate::Result<()> {
        let w = self.begin_write()?;
        {
            let mut meta = w.open_table(T::meta()).map_err(into_store_error)?;
            advance_tombstone_prune_frontier_in_meta(&mut meta, origin_actor, sequence)?;
        }
        self.commit_store_write(w, false)?;
        Ok(())
    }

    /// Records the deleting actor and local observation time for a new durable tombstone.
    #[inline]
    pub(super) fn local_tombstone(&self, sequence: u64) -> TombstoneRecord {
        TombstoneRecord::new(sequence, C::actor_to_bytes(&self.actor), now_unix_ms())
    }

    /// Builds the exact deleted leaf inserted into the MST for one tombstone.
    ///
    /// The MST does not store full tombstone metadata, only the fields that affect
    /// convergence and root calculation. `observed_at_unix_ms` is intentionally excluded
    /// because it is local GC metadata and would make roots differ across replicas.
    #[inline]
    pub(super) fn deleted_entry(record: &TombstoneRecord) -> Entry<C::Snapshot> {
        Entry::Deleted {
            ts: record.sequence,
            origin_actor: record.origin_actor.clone(),
        }
    }

    /// Fills missing local observation time for a tombstone received from the wire.
    ///
    /// Sync carries origin sequence and actor, but not the receiver's observation timestamp.
    /// The timestamp is local-only GC metadata, so each node stamps inbound tombstones when
    /// it first prepares them for durable storage.
    pub(super) fn normalize_incoming_tombstone(
        mut record: TombstoneRecord,
        observed_at_unix_ms: u64,
    ) -> TombstoneRecord {
        if record.observed_at_unix_ms == 0 {
            record.observed_at_unix_ms = observed_at_unix_ms;
        }
        record
    }

    /// Selects the durable tombstone that should represent one deleted key.
    ///
    /// Sequence is the primary monotonic delete generation. Origin actor is only a stable
    /// tie-breaker for the rare case where two actors create same-sequence tombstones for
    /// the same key before those deletes converge.
    pub(super) fn merge_tombstone_records(
        current: Option<TombstoneRecord>,
        incoming: TombstoneRecord,
    ) -> TombstoneRecord {
        match current {
            Some(current) if !incoming.dominates(&current) => current,
            _ => incoming,
        }
    }

    /// Applies a sequence-only deletion using the local actor, preserving newer tombstones.
    pub async fn apply_tombstone(&self, k: &C::Key, ts: u64) -> io::Result<()> {
        let _write_guard = self.write_lock.lock().await;
        self.recover_database().await?;
        let mst_was_current = self.mst_matches_storage();

        // This scalar helper is kept for local/test callers that only have a
        // tombstone sequence. Sync delta application uses TombstoneRecord directly
        // so it can preserve the remote origin actor.
        let incoming = self.local_tombstone(ts);
        let next_tombstone = {
            let r = self.begin_read()?;
            let meta = r.open_table(T::meta()).map_err(into_store_error)?;
            let tombs = r.open_table(T::tombs()).map_err(into_store_error)?;
            let kb = Self::encode_key(k);
            let frontier_key = tombstone_prune_frontier_key(&incoming.origin_actor);
            let pruned_sequence = meta
                .get(frontier_key.as_str())
                .map_err(into_store_error)?
                .map(|row| row.value())
                .unwrap_or(0);

            // If GC has already forgotten this origin sequence, do not recreate
            // a tombstone row or an MST leaf for it. A frontier of zero means no
            // pruning has happened for that origin yet.
            if pruned_sequence > 0 && incoming.sequence <= pruned_sequence {
                return Ok(());
            }

            // Keep whichever tombstone is newer by sequence, with origin actor as
            // a deterministic tie-breaker. This prevents a stale delete from
            // downgrading a newer local tombstone.
            let current = match tombs.get(kb.as_slice()).map_err(into_store_error)? {
                Some(row) => Some(Self::decode_tombstone(row.value())?),
                None => None,
            };

            Self::merge_tombstone_records(current, incoming)
        };

        let w = self.begin_write()?;
        let kb = Self::encode_key(k);
        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            let _ = values.remove(kb.as_slice()).map_err(into_store_error)?;
        }
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombs_by_observed = w
                .open_table(T::tombs_by_observed())
                .map_err(into_store_error)?;

            // Replacing a tombstone requires removing the previous age-index row
            // first. The timestamp is part of the old payload, not derivable from
            // the key or from the incoming record.
            let old = match tombs.get(kb.as_slice()).map_err(into_store_error)? {
                Some(row) => Some(Self::decode_tombstone(row.value())?),
                None => None,
            };

            if let Some(record) = old {
                let index_key = tombstone_observed_index_key(kb.as_slice(), &record);
                let _ = tombs_by_observed
                    .remove(index_key.as_slice())
                    .map_err(into_store_error)?;
            }

            // Write both tombstone representations together so crashes cannot
            // leave the primary table and GC index logically out of step after commit.
            tombs
                .insert(
                    kb.as_slice(),
                    Self::encode_tombstone(&next_tombstone)?.as_slice(),
                )
                .map_err(into_store_error)?;

            let index_key = tombstone_observed_index_key(kb.as_slice(), &next_tombstone);
            tombs_by_observed
                .insert(index_key.as_slice(), &[] as &[u8])
                .map_err(into_store_error)?;
        }
        self.commit_store_write(w, true)?;

        if mst_was_current {
            let mut t = self.mst.write().await;
            t.upsert(k.clone(), &Self::deleted_entry(&next_tombstone));
            self.record_indexed_changes();
        }
        Ok(())
    }
}
