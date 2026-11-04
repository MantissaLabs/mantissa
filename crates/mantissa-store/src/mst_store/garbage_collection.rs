//! Bounded tombstone pruning and adapter-controlled register compaction.
//!
//! Callers supply the peer convergence barrier. These passes keep durable tables and
//! the Merkle tree consistent while limiting the rows examined or changed per pass.

use super::tombstones::{
    advance_tombstone_prune_frontier_in_meta, decode_tombstone_observed_index_key,
    tombstone_observed_index_key,
};
use super::{CrdtMstStore, Entry, into_store_error};
use crate::adapter::RegAdapter;
use crate::error::Error;
use crate::gc::{GcBarrier, StoreGcPolicy, StoreGcReport};
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;

/// Candidate tombstone age-index row selected for one GC pass.
struct TombstoneGcCandidate {
    index_key: Vec<u8>,
    key_bytes: Vec<u8>,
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
    /// The store owns only the local mechanics: scanning the age index, removing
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
        let _write_guard = self.write_lock.lock().await;
        self.ensure_mst_matches_storage().await?;
        if barrier.root_schema_version != self.current_root_schema_version() {
            return Err(Box::new(Error::Other(format!(
                "tombstone GC barrier root schema {} does not match current store root schema {}",
                barrier.root_schema_version,
                self.current_root_schema_version()
            ))));
        }

        let retention_cutoff = now_unix_ms.saturating_sub(policy.tombstone_min_retention_ms);
        let eligible_before_unix_ms = barrier.safe_observed_before_unix_ms.min(retention_cutoff);
        let candidates = self.collect_tombstone_gc_candidates(
            eligible_before_unix_ms,
            policy.tombstone_batch_limit,
            &mut report,
        )?;
        if candidates.is_empty() {
            return Ok(report);
        }

        report.tombstones_pruned =
            self.prune_tombstone_gc_candidates(&candidates, eligible_before_unix_ms)?;
        if report.tombstones_pruned > 0 {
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

    /// Collects tombstone index rows older than the exclusive GC cutoff.
    ///
    /// The age index is ordered by big-endian observed time, so scanning can stop
    /// as soon as the first non-eligible row is reached.
    fn collect_tombstone_gc_candidates(
        &self,
        eligible_before_unix_ms: u64,
        batch_limit: usize,
        report: &mut StoreGcReport,
    ) -> crate::Result<Vec<TombstoneGcCandidate>> {
        let r = self.begin_read()?;
        let tombs_by_observed = r
            .open_table(T::tombs_by_observed())
            .map_err(into_store_error)?;
        let mut candidates = Vec::with_capacity(batch_limit.min(1024));
        let mut it = tombs_by_observed.iter().map_err(into_store_error)?;

        while candidates.len() < batch_limit {
            let Some(row) = it.next() else {
                break;
            };
            let (index_key_guard, _) = row.map_err(into_store_error)?;
            let index_key = index_key_guard.value();
            let (observed_at_unix_ms, key_bytes) = decode_tombstone_observed_index_key(index_key)?;
            if observed_at_unix_ms >= eligible_before_unix_ms {
                break;
            }

            report.tombstones_scanned = report.tombstones_scanned.saturating_add(1);
            candidates.push(TombstoneGcCandidate {
                index_key: index_key.to_vec(),
                key_bytes: key_bytes.to_vec(),
            });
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
    /// deletion. If the primary row is missing or now points at a different
    /// observed-time index key, only the stale secondary index row is removed.
    fn prune_tombstone_gc_candidates(
        &self,
        candidates: &[TombstoneGcCandidate],
        eligible_before_unix_ms: u64,
    ) -> crate::Result<usize> {
        let w = self.begin_write()?;
        let mut pruned = 0usize;
        {
            let mut tombs = w.open_table(T::tombs()).map_err(into_store_error)?;
            let mut tombs_by_observed = w
                .open_table(T::tombs_by_observed())
                .map_err(into_store_error)?;
            let mut meta = w.open_table(T::meta()).map_err(into_store_error)?;

            for candidate in candidates {
                let current = match tombs
                    .get(candidate.key_bytes.as_slice())
                    .map_err(into_store_error)?
                {
                    Some(row) => Some(Self::decode_tombstone(row.value())?),
                    None => None,
                };

                let Some(record) = current else {
                    let _ = tombs_by_observed
                        .remove(candidate.index_key.as_slice())
                        .map_err(into_store_error)?;
                    continue;
                };

                let expected_index_key =
                    tombstone_observed_index_key(candidate.key_bytes.as_slice(), &record);
                if expected_index_key != candidate.index_key
                    || record.observed_at_unix_ms >= eligible_before_unix_ms
                {
                    let _ = tombs_by_observed
                        .remove(candidate.index_key.as_slice())
                        .map_err(into_store_error)?;
                    continue;
                }

                let _ = tombs
                    .remove(candidate.key_bytes.as_slice())
                    .map_err(into_store_error)?;
                let _ = tombs_by_observed
                    .remove(candidate.index_key.as_slice())
                    .map_err(into_store_error)?;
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
