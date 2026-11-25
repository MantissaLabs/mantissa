//! Bounded tombstone pruning and adapter-controlled register compaction.
//!
//! Callers supply the peer convergence barrier. These passes keep durable tables and
//! the Merkle tree consistent while limiting the rows examined or changed per pass.

use super::tombstones::{advance_tombstone_prune_frontier_in_meta, tombstone_index_key};
use super::{CrdtMstStore, Entry, into_store_error};
use crate::adapter::RegAdapter;
use crate::database::ReadTable;
use crate::error::Error;
use crate::gc::{GcBarrier, StoreGcPolicy, StoreGcReport};
use crate::table_set::{TableSet, TombstoneIndexKey};
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;

/// Candidate tombstone selected in deletion sequence order for one GC pass.
struct TombstoneGcCandidate {
    origin_actor: Vec<u8>,
    sequence: u64,
    key_bytes: Vec<u8>,
}

/// Scans one range of origins in deletion order. Later deletions from an origin
/// must wait if peers still need to keep an earlier deletion from that origin.
fn scan_tombstone_origins(
    index: &ReadTable<'_, TombstoneIndexKey<'static>, u64>,
    start_at_origin: &[u8],
    stop_before_origin: Option<&[u8]>,
    eligible_before_unix_ms: u64,
    batch_limit: usize,
    candidates: &mut Vec<TombstoneGcCandidate>,
) -> crate::Result<()> {
    let mut first_origin = start_at_origin.to_vec();
    'origins: loop {
        if stop_before_origin.is_some_and(|limit| first_origin.as_slice() >= limit) {
            return Ok(());
        }

        // The index sorts by origin, sequence, then row key. Start at the first key for this origin.
        let first_index_key = (first_origin.as_slice(), 0, &[][..]);
        for row in index.range(first_index_key..).map_err(into_store_error)? {
            let (key, observed_at) = row.map_err(into_store_error)?;
            let (origin_actor, sequence, key_bytes) = key.value();
            if stop_before_origin.is_some_and(|limit| origin_actor >= limit) {
                return Ok(());
            }
            if observed_at.value() >= eligible_before_unix_ms {
                // Appending zero gives the first key after this origin in byte order.
                first_origin.clear();
                first_origin.extend_from_slice(origin_actor);
                first_origin.push(0);
                continue 'origins;
            }

            candidates.push(TombstoneGcCandidate {
                origin_actor: origin_actor.to_vec(),
                sequence,
                key_bytes: key_bytes.to_vec(),
            });
            if candidates.len() == batch_limit {
                return Ok(());
            }
        }

        return Ok(());
    }
}

/// Candidate register row selected for one compaction pass.
struct RegisterCompactionCandidate<C: RegAdapter> {
    key_bytes: Vec<u8>,
    original_reg_bytes: Vec<u8>,
    key: C::Key,
    reg: C::Reg,
    snapshot: C::Snapshot,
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
    /// Garbage-collects tombstones proven safe by an external sync barrier.
    ///
    /// The store owns only the local mechanics: scanning the deletion index, removing
    /// eligible primary/index rows, advancing the per-origin prune frontier, and
    /// refreshing the in-memory MST. The caller is responsible for passing a
    /// barrier built from active peer/root-equality state.
    pub async fn garbage_collect_tombstones(
        &self,
        policy: &StoreGcPolicy,
        barrier: GcBarrier,
        now_unix_ms: u64,
    ) -> crate::Result<StoreGcReport> {
        let mut report = StoreGcReport::default();
        if policy.tombstone_batch_limit == 0 {
            return Ok(report);
        }

        // Scan before taking the write lock so writers can proceed during candidate selection.
        self.recover_database().await?;
        let change_clock_before_scan = self.change_clock();
        let retention_cutoff = now_unix_ms.saturating_sub(policy.tombstone_min_retention_ms);
        let eligible_before_unix_ms = barrier.safe_observed_before_unix_ms.min(retention_cutoff);
        let candidates = self.collect_tombstone_gc_candidates(
            eligible_before_unix_ms,
            policy.tombstone_batch_limit,
        )?;
        report.tombstones_scanned = candidates.len();

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let root_schema_version = self.current_root_schema_version();
        if barrier.root_schema_version != root_schema_version {
            return Err(Box::new(Error::Other(format!(
                "tombstone GC barrier root schema {} does not match current store root schema {root_schema_version}",
                barrier.root_schema_version,
            ))));
        }

        if candidates.is_empty() {
            return Ok(report);
        }

        // A write or database recovery may have changed the order of eligible deletions.
        if change_clock_before_scan != self.change_clock() {
            return Ok(report);
        }

        report.tombstones_pruned =
            self.prune_tombstone_gc_candidates(&candidates, eligible_before_unix_ms)?;
        if report.tombstones_pruned > 0 {
            if let Some(last) = candidates.last() {
                let mut next_origin = self.next_tombstone_gc_origin.lock();
                next_origin.clone_from(&last.origin_actor);

                // The zero suffix sorts immediately after this origin in byte order.
                next_origin.push(0);
            }

            // The MST crate currently supports upsert but not delete. Rebuild
            // once per GC batch instead of trying to emulate removal with a
            // sentinel leaf, which would keep deleted keys in the root.
            self.replace_mst_from_storage().await?;
        }

        Ok(report)
    }

    /// Compacts register rows according to the adapter's opt-in policy.
    ///
    /// This store-level pass owns only the generic mechanics: scan value rows,
    /// ask the adapter whether each decoded register should be rewritten, commit
    /// bounded rewrites, and update the in-memory MST leaves. Domain-specific
    /// decisions about which MVReg values can be dropped belong in
    /// `RegAdapter::compact_reg`.
    pub async fn compact_registers(&self, policy: &StoreGcPolicy) -> crate::Result<StoreGcReport> {
        let mut report = StoreGcReport::default();
        let Some(max_values) = policy.mvreg_max_values else {
            return Ok(report);
        };
        if max_values == 0 || policy.mvreg_batch_limit == 0 {
            return Ok(report);
        }

        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        let candidates = self.collect_register_compaction_candidates(
            max_values,
            policy.mvreg_batch_limit,
            &mut report,
        )?;
        if candidates.is_empty() {
            return Ok(report);
        }

        let applied = self.write_register_compaction_candidates(&candidates)?;
        if applied.is_empty() {
            return Ok(report);
        }

        report.registers_compacted = applied.len();
        let mut tree = self.mst.write().await;
        for index in applied {
            let candidate = &candidates[index];
            tree.upsert(
                candidate.key.clone(),
                &Entry::Active(candidate.snapshot.clone()),
            );
        }
        self.record_indexed_changes();

        Ok(report)
    }

    /// Collects eligible tombstones in sequence order for each origin actor.
    ///
    /// Peers discard every sequence at or below an advertised cutoff. Stop at
    /// the first tombstone that is too recent so the cutoff cannot skip a delete
    /// this node still needs to keep. Start after the last batch's origin so
    /// later origins get a turn even when the first origin keeps filling batches.
    fn collect_tombstone_gc_candidates(
        &self,
        eligible_before_unix_ms: u64,
        batch_limit: usize,
    ) -> crate::Result<Vec<TombstoneGcCandidate>> {
        let read = self.begin_read()?;
        let index = read
            .open_table(T::tombstone_index())
            .map_err(into_store_error)?;
        let mut candidates = Vec::with_capacity(batch_limit.min(1024));
        let resume_origin = self.next_tombstone_gc_origin.lock().clone();

        // Give origins after the previous batch the first chance to fill this one.
        scan_tombstone_origins(
            &index,
            &resume_origin,
            None,
            eligible_before_unix_ms,
            batch_limit,
            &mut candidates,
        )?;

        // If there is room left, wrap to the first origin and stop where the first scan started.
        if candidates.len() < batch_limit && !resume_origin.is_empty() {
            scan_tombstone_origins(
                &index,
                &[],
                Some(&resume_origin),
                eligible_before_unix_ms,
                batch_limit,
                &mut candidates,
            )?;
        }

        Ok(candidates)
    }

    /// Collects value rows whose adapter wants to compact their decoded register.
    ///
    /// The batch limit bounds rows inspected, not just rows rewritten. This keeps
    /// a pass predictable even when most domains use the default no-op adapter
    /// hook or most registers are already within policy.
    fn collect_register_compaction_candidates(
        &self,
        max_values: usize,
        batch_limit: usize,
        report: &mut StoreGcReport,
    ) -> crate::Result<Vec<RegisterCompactionCandidate<C>>> {
        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let mut candidates = Vec::new();
        let mut it = values.iter().map_err(into_store_error)?;

        while report.registers_scanned < batch_limit {
            let Some(row) = it.next() else {
                break;
            };
            let (key_guard, reg_guard) = row.map_err(into_store_error)?;
            let key_bytes = key_guard.value().to_vec();
            let original_reg_bytes = reg_guard.value().to_vec();
            let key = Self::decode_key(&key_bytes)?;
            let reg = Self::decode_reg(&original_reg_bytes)?;
            report.registers_scanned = report.registers_scanned.saturating_add(1);

            let Some(compacted) = C::compact_reg(reg, max_values)? else {
                continue;
            };
            let snapshot = self.snapshot_reg_for_current_version(&compacted);
            candidates.push(RegisterCompactionCandidate {
                key_bytes,
                original_reg_bytes,
                key,
                reg: compacted,
                snapshot,
            });
        }

        Ok(candidates)
    }

    /// Writes compacted register candidates whose source rows have not changed.
    ///
    /// Compaction scans through a read transaction and rewrites later in a write
    /// transaction. Verifying the original row bytes avoids overwriting a newer
    /// upsert or sync merge that committed between those two phases.
    fn write_register_compaction_candidates(
        &self,
        candidates: &[RegisterCompactionCandidate<C>],
    ) -> crate::Result<Vec<usize>> {
        let w = self.begin_write()?;
        let mut applied = Vec::new();
        {
            let mut values = w.open_table(T::values()).map_err(into_store_error)?;
            for (index, candidate) in candidates.iter().enumerate() {
                let current_matches = match values
                    .get(candidate.key_bytes.as_slice())
                    .map_err(into_store_error)?
                {
                    Some(current) => current.value() == candidate.original_reg_bytes.as_slice(),
                    None => false,
                };
                if !current_matches {
                    continue;
                }

                let encoded = Self::encode_reg(&candidate.reg)?;
                values
                    .insert(candidate.key_bytes.as_slice(), encoded.as_slice())
                    .map_err(into_store_error)?;
                applied.push(index);
            }
        }
        self.commit_store_write(w, !applied.is_empty())?;

        Ok(applied)
    }

    /// Removes selected tombstones and advances prune frontiers in one transaction.
    ///
    /// Each candidate is verified against the primary tombstone row before
    /// deletion. Missing or replaced primary rows leave no delete to prune,
    /// so only their stale index entries are removed.
    fn prune_tombstone_gc_candidates(
        &self,
        candidates: &[TombstoneGcCandidate],
        eligible_before_unix_ms: u64,
    ) -> crate::Result<usize> {
        let w = self.begin_write()?;
        let mut pruned = 0usize;
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut index = w
                .open_table(T::tombstone_index())
                .map_err(into_store_error)?;
            let mut meta = w.open_table(T::meta()).map_err(into_store_error)?;

            for candidate in candidates {
                let key_bytes = candidate.key_bytes.as_slice();
                let index_key = (
                    candidate.origin_actor.as_slice(),
                    candidate.sequence,
                    key_bytes,
                );
                let current = match tombs.get(key_bytes).map_err(into_store_error)? {
                    Some(row) => Some(Self::decode_tombstone(row.value())?),
                    None => None,
                };

                let Some(record) = current else {
                    index.remove(index_key).map_err(into_store_error)?;
                    continue;
                };

                if tombstone_index_key(key_bytes, &record) != index_key {
                    index.remove(index_key).map_err(into_store_error)?;
                    continue;
                }
                if record.observed_at_unix_ms >= eligible_before_unix_ms {
                    return Err(Box::new(Error::Other(
                        "tombstone observation time changed during garbage collection".into(),
                    )));
                }

                tombs.remove(key_bytes).map_err(into_store_error)?;
                index.remove(index_key).map_err(into_store_error)?;
                advance_tombstone_prune_frontier_in_meta(
                    &mut meta,
                    &record.origin_actor,
                    record.sequence,
                )?;
                pruned = pruned.saturating_add(1);
            }
        }
        self.commit_store_write(w, pruned > 0)?;
        Ok(pruned)
    }
}
