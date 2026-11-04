//! Page comparisons, semantic row digests, and range exports for peer synchronization.

use super::{
    CrdtMstStore, Entry, PageDigestRange, Registers, RegistersAndTombs, RowDigest, Tombstones,
    into_store_error,
};
use crate::adapter::RegAdapter;
use crate::error::Error;
use crate::table_set::TableSet;
use merkle_search_tree::diff::{PageRange, diff};
use merkle_search_tree::digest::Hasher as MstHasher;
use merkle_search_tree::digest::PageDigest;
use redb::ReadableTable;
use std::collections::{HashMap, HashSet};

/// Matches ascending MST row keys against a start-sorted view of requested ranges.
///
/// The cursor borrows the ranges and advances monotonically with `node_iter()`, so
/// each range is visited at most once instead of scanning every range for every row.
struct SortedRangeCursor<'a> {
    ranges: Vec<&'a PageDigestRange>,
    index: usize,
}

impl<'a> SortedRangeCursor<'a> {
    /// Builds the temporary sorted range view without copying range boundaries.
    fn new(ranges: &'a [PageDigestRange]) -> Self {
        let mut ranges: Vec<_> = ranges
            .iter()
            .filter(|range| range.start <= range.end)
            .collect();
        ranges.sort_unstable_by(|left, right| {
            left.start
                .cmp(&right.start)
                .then_with(|| left.end.cmp(&right.end))
        });
        Self { ranges, index: 0 }
    }

    /// Returns whether the next ascending row key is covered by any range.
    fn contains(&mut self, key: &[u8]) -> bool {
        while let Some(range) = self.ranges.get(self.index) {
            if key < range.start.as_slice() {
                return false;
            }
            if key <= range.end.as_slice() {
                return true;
            }
            self.index += 1;
        }
        false
    }
}

/// Rebuilds borrowed MST page ranges after validating their network representation.
fn page_ranges_for_diff<'a>(
    ranges: &'a [PageDigestRange],
) -> crate::Result<Vec<PageRange<'a, Vec<u8>>>> {
    let mut pages = Vec::with_capacity(ranges.len());
    for range in ranges {
        if range.start > range.end {
            return Err(Box::new(Error::Other(
                "invalid MST page range: start exceeds end".to_string(),
            )));
        }
        let hash = <[u8; 16]>::try_from(range.hash.as_slice()).map_err(|_| {
            Box::new(Error::Other(format!(
                "invalid MST page digest width: expected 16 bytes, got {}",
                range.hash.len()
            )))
        })?;
        pages.push(PageRange::new(
            &range.start,
            &range.end,
            PageDigest::new(hash),
        ));
    }
    Ok(pages)
}

/// Computes the minimal remote key ranges that are missing or different locally.
pub fn compute_want_from_have(
    remote: &[PageDigestRange],
    local: &[PageDigestRange],
) -> crate::Result<Vec<PageDigestRange>> {
    let remote_pages = page_ranges_for_diff(remote)?;
    let local_pages = page_ranges_for_diff(local)?;

    Ok(diff(local_pages, remote_pages)
        .into_iter()
        .map(|range| PageDigestRange {
            start: range.start().clone(),
            end: range.end().clone(),
            // Delta export consumes only the minimal inclusive key bounds.
            hash: Vec::new(),
        })
        .collect())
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
    /// Returns complete page summaries so anti-entropy can locate mismatched key ranges.
    pub async fn page_range_summary(&self) -> crate::Result<Vec<PageDigestRange>> {
        let mut t = self.lock_mst_for_write().await?;
        // Page summaries use the hashes cached during root calculation.
        let _ = t.root_hash();
        let prs = t.serialise_page_ranges().unwrap_or_default();

        let out: Vec<PageDigestRange> = prs
            .into_iter()
            .map(|pr| PageDigestRange {
                start: C::key_to_bytes(pr.start()),
                end: C::key_to_bytes(pr.end()),
                hash: pr.hash().as_ref().to_vec(),
            })
            .collect();
        Ok(out)
    }

    /// Projects page summaries for a peer's negotiated schema without replacing the cached tree.
    pub async fn page_range_summary_at_version(
        &self,
        root_schema_version: u32,
    ) -> crate::Result<Vec<PageDigestRange>> {
        let mut current = self.lock_mst_for_write().await?;
        let mut projected;
        let tree = if root_schema_version == self.current_root_schema_version() {
            &mut *current
        } else {
            (projected, _) = self.build_mst_from_storage(root_schema_version)?;
            &mut projected
        };
        let _ = tree.root_hash();
        let prs = tree.serialise_page_ranges().unwrap_or_default();

        let out: Vec<PageDigestRange> = prs
            .into_iter()
            .map(|pr| PageDigestRange {
                start: C::key_to_bytes(pr.start()),
                end: C::key_to_bytes(pr.end()),
                hash: pr.hash().as_ref().to_vec(),
            })
            .collect();
        Ok(out)
    }

    /// Loads durable rows in requested MST ranges so anti-entropy can send complete deltas.
    ///
    /// Overlapping inclusive ranges are deduplicated by encoded key.
    pub fn export_page_ranges_delta(
        &self,
        want: &[PageDigestRange],
    ) -> crate::Result<RegistersAndTombs<C::Key, C::Reg>> {
        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tombstones = r.open_table(T::tombs()).map_err(into_store_error)?;
        let mut registers_out = Vec::new();
        let mut tombstones_out = Vec::new();
        let mut seen_regs = HashSet::new();
        let mut seen_tombs = HashSet::new();

        for range in want {
            let start = range.start.as_slice();
            let end = range.end.as_slice();

            for row in values.range(start..=end).map_err(into_store_error)? {
                let (key_guard, value_guard) = row.map_err(into_store_error)?;
                let key_bytes = key_guard.value();
                if !seen_regs.insert(key_bytes.to_vec()) {
                    continue;
                }
                registers_out.push((
                    Self::decode_key(key_bytes)?,
                    Self::decode_reg(value_guard.value())?,
                ));
            }

            for row in tombstones.range(start..=end).map_err(into_store_error)? {
                let (key_guard, tombstone_guard) = row.map_err(into_store_error)?;
                let key_bytes = key_guard.value();
                if !seen_tombs.insert(key_bytes.to_vec()) {
                    continue;
                }
                tombstones_out.push((
                    Self::decode_key(key_bytes)?,
                    Self::decode_tombstone(tombstone_guard.value())?,
                ));
            }
        }

        Ok((registers_out, tombstones_out))
    }

    /// Returns semantic row digests for local entries inside requested page ranges.
    ///
    /// The digest uses the same versioned `Entry` projection as MST roots. Callers can therefore
    /// advertise rows they already have without making node-local timestamps or other excluded
    /// metadata visible to anti-entropy.
    pub async fn row_digests_for_ranges(
        &self,
        want: &[PageDigestRange],
        root_schema_version: u32,
    ) -> crate::Result<Vec<RowDigest>> {
        let tree = self.lock_mst_for_read().await?;
        if root_schema_version != self.current_root_schema_version() {
            return self.row_digests_from_disk(want, root_schema_version);
        }

        let mut range_cursor = SortedRangeCursor::new(want);
        Ok(tree
            .node_iter()
            .filter_map(|node| {
                let key = node.key().as_ref();
                range_cursor.contains(key).then(|| RowDigest {
                    key: key.to_vec(),
                    digest: *node.value_hash().as_bytes(),
                })
            })
            .collect())
    }

    /// Recomputes row digests from disk when sync requests a different root schema version.
    fn row_digests_from_disk(
        &self,
        want: &[PageDigestRange],
        root_schema_version: u32,
    ) -> crate::Result<Vec<RowDigest>> {
        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tombstones = r.open_table(T::tombs()).map_err(into_store_error)?;

        let mut out = Vec::new();
        let mut seen = HashSet::new();

        for range in want {
            let start = range.start.as_slice();
            let end = range.end.as_slice();

            for row in values.range(start..=end).map_err(into_store_error)? {
                let (key_guard, value_guard) = row.map_err(into_store_error)?;
                let key = key_guard.value();
                if !seen.insert(key.to_vec()) {
                    continue;
                }
                let reg = Self::decode_reg(value_guard.value())?;
                let entry = Entry::Active(C::snapshot_reg_at_version(&reg, root_schema_version));
                out.push(RowDigest {
                    key: key.to_vec(),
                    digest: self.semantic_entry_digest(&entry),
                });
            }

            for row in tombstones.range(start..=end).map_err(into_store_error)? {
                let (key_guard, tombstone_guard) = row.map_err(into_store_error)?;
                let key = key_guard.value();
                if !seen.insert(key.to_vec()) {
                    continue;
                }
                let tombstone = Self::decode_tombstone(tombstone_guard.value())?;
                let entry = Self::deleted_entry(&tombstone);
                out.push(RowDigest {
                    key: key.to_vec(),
                    digest: self.semantic_entry_digest(&entry),
                });
            }
        }

        Ok(out)
    }

    /// Returns sender row keys whose cached semantic digest is absent or different remotely.
    async fn differing_row_keys(
        &self,
        want: &[PageDigestRange],
        have_rows: &[RowDigest],
        root_schema_version: u32,
    ) -> crate::Result<HashSet<Vec<u8>>> {
        let have_by_key: HashMap<&[u8], &[u8; 16]> = have_rows
            .iter()
            .map(|row| (row.key.as_slice(), &row.digest))
            .collect();

        let tree = self.lock_mst_for_read().await?;
        if root_schema_version != self.current_root_schema_version() {
            return Ok(self
                .row_digests_from_disk(want, root_schema_version)?
                .into_iter()
                .filter(|row| have_by_key.get(row.key.as_slice()).copied() != Some(&row.digest))
                .map(|row| row.key)
                .collect());
        }

        let mut range_cursor = SortedRangeCursor::new(want);
        Ok(tree
            .node_iter()
            .filter_map(|node| {
                let key = node.key().as_ref();
                (range_cursor.contains(key)
                    && have_by_key.get(key).copied() != Some(node.value_hash().as_bytes()))
                .then(|| key.to_vec())
            })
            .collect())
    }

    /// Exports only rows in requested ranges that differ from the requester's semantic digests.
    ///
    /// Range scans and overlap deduplication match the regular delta exporter. Filtering happens
    /// before register encoding so unchanged CRDT rows never enter the streamed payload.
    pub async fn export_page_ranges_delta_filtered(
        &self,
        want: &[PageDigestRange],
        have_rows: &[RowDigest],
        root_schema_version: u32,
    ) -> crate::Result<RegistersAndTombs<C::Key, C::Reg>> {
        let differing_keys = self
            .differing_row_keys(want, have_rows, root_schema_version)
            .await?;
        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tombstones = r.open_table(T::tombs()).map_err(into_store_error)?;

        let mut registers_out: Vec<(C::Key, C::Reg)> = Vec::new();
        let mut tombstones_out: Tombstones<C::Key> = Vec::new();

        let mut seen_regs: HashSet<Vec<u8>> = HashSet::new();
        let mut seen_tombs: HashSet<Vec<u8>> = HashSet::new();

        for range in want {
            let start = range.start.as_slice();
            let end = range.end.as_slice();

            {
                for row in values.range(start..=end).map_err(into_store_error)? {
                    let (k_g, v_g) = row.map_err(into_store_error)?;
                    let k_bytes = k_g.value();
                    if !seen_regs.insert(k_bytes.to_vec()) {
                        continue;
                    }
                    if !differing_keys.contains(k_bytes) {
                        continue;
                    }
                    let reg = Self::decode_reg(v_g.value())?;
                    let key = Self::decode_key(k_bytes)?;
                    registers_out.push((key, reg));
                }
            }

            // Tombstones in [start, end].
            //
            // Export from the primary tombstone table so the receiver gets the
            // complete TombstoneRecord. The observed-time index is deliberately
            // local-only and is never streamed to peers.
            {
                for row in tombstones.range(start..=end).map_err(into_store_error)? {
                    let (k_g, tombstone_g) = row.map_err(into_store_error)?;
                    let k_bytes = k_g.value();
                    if !seen_tombs.insert(k_bytes.to_vec()) {
                        continue;
                    }
                    if !differing_keys.contains(k_bytes) {
                        continue;
                    }
                    let tombstone = Self::decode_tombstone(tombstone_g.value())?;
                    let key = Self::decode_key(k_bytes)?;
                    tombstones_out.push((key, tombstone));
                }
            }
        }

        Ok((registers_out, tombstones_out))
    }

    /// Hashes one semantic MST entry into the fixed-width digest used for row filtering.
    fn semantic_entry_digest(&self, entry: &Entry<C::Snapshot>) -> [u8; 16] {
        *self.hasher.hash(entry).as_bytes()
    }

    /// Encodes exported register rows into the opaque sync payload representation.
    pub fn encode_register_delta(
        &self,
        regs: Registers<C::Key, C::Reg>,
    ) -> crate::Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::with_capacity(regs.len());
        for (key, reg) in regs {
            out.push((Self::encode_key(&key), Self::encode_reg(&reg)?));
        }
        Ok(out)
    }
}
