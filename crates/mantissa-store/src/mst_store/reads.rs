//! Durable register and tombstone reads for component lookups and maintenance scans.

use super::{
    CrdtMstStore, Entry, Registers, RegistersAndTombs, SnapshotsAndTombs, into_store_error,
};
use crate::adapter::RegAdapter;
use crate::codec::TombstoneRecord;
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use redb::ReadableTable;
use std::ops::Bound;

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
    /// Checks durable value presence without decoding a register or reading the tree.
    pub fn exists(&self, k: &C::Key) -> crate::Result<bool> {
        let r = self.begin_read()?;
        let t = r.open_table(T::values()).map_err(into_store_error)?;
        Ok(t.get(Self::encode_key(k).as_slice())
            .map_err(into_store_error)?
            .is_some())
    }

    /// Checks whether durable deletion metadata exists for a key during synchronization.
    pub fn has_tombstone(&self, k: &C::Key) -> crate::Result<bool> {
        let r = self.begin_read()?;
        let t = r.open_table(T::tombs()).map_err(into_store_error)?;
        Ok(t.get(Self::encode_key(k).as_slice())
            .map_err(into_store_error)?
            .is_some())
    }

    /// Loads snapshots and tombstones for callers that need the complete durable state.
    pub fn load_all(&self) -> crate::Result<SnapshotsAndTombs<C::Key, C::Snapshot>> {
        let mut actives = Vec::new();
        let mut tombs = Vec::new();
        self.load_all_into(&mut actives, &mut tombs)?;
        Ok((actives, tombs))
    }

    /// Loads full registers and tombstones when callers need values omitted from tree snapshots.
    ///
    /// This is reserved for callers that need access to full concurrent values
    /// instead of the MST snapshot projection derived from them.
    pub fn load_all_regs(&self) -> crate::Result<RegistersAndTombs<C::Key, C::Reg>> {
        let mut actives = Vec::new();
        let mut tombs = Vec::new();
        self.load_all_regs_into(&mut actives, &mut tombs)?;
        Ok((actives, tombs))
    }

    /// Reads an indexed range of full registers for domains with separate row types.
    pub fn load_regs_in_range(
        &self,
        start: &C::Key,
        end: &C::Key,
    ) -> crate::Result<Registers<C::Key, C::Reg>> {
        self.load_regs_page(Bound::Included(start), end, usize::MAX)
    }

    /// Reads a bounded page in stored key order so callers can resume after a returned key.
    pub fn load_regs_page(
        &self,
        start: Bound<&C::Key>,
        end: &C::Key,
        limit: usize,
    ) -> crate::Result<Registers<C::Key, C::Reg>> {
        let start = start.map(Self::encode_key);
        let end = Self::encode_key(end);
        let read = self.begin_read()?;
        let values = read.open_table(T::values()).map_err(into_store_error)?;
        let rows = values
            .range::<&[u8]>((
                start.as_ref().map(|key| key.as_slice()),
                Bound::Included(end.as_slice()),
            ))
            .map_err(into_store_error)?;

        rows.take(limit)
            .map(|row| {
                let (key, register) = row.map_err(into_store_error)?;
                Ok((
                    Self::decode_key(key.value())?,
                    Self::decode_reg(register.value())?,
                ))
            })
            .collect()
    }

    /// Loads durable snapshots and tombstones into reusable buffers for store scans.
    ///
    /// Callers must discard the buffered rows on error because the scan may be incomplete.
    pub fn load_all_into(
        &self,
        actives: &mut Vec<(C::Key, C::Snapshot)>,
        tombs: &mut Vec<(C::Key, TombstoneRecord)>,
    ) -> crate::Result<()> {
        actives.clear();
        tombs.clear();

        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tomb_table = r.open_table(T::tombs()).map_err(into_store_error)?;

        {
            for row in values.iter().map_err(into_store_error)? {
                let (k, v) = row.map_err(into_store_error)?;
                let key = Self::decode_key(k.value())?;
                let reg = Self::decode_reg(v.value())?;
                actives.push((
                    key,
                    C::snapshot_reg_at_version(&reg, self.current_root_schema_version()),
                ));
            }
        }

        {
            for row in tomb_table.iter().map_err(into_store_error)? {
                let (k, tombstone) = row.map_err(into_store_error)?;
                tombs.push((
                    Self::decode_key(k.value())?,
                    Self::decode_tombstone(tombstone.value())?,
                ));
            }
        }

        Ok(())
    }

    /// Populate caller-provided buffers with all raw registers and tombstones.
    ///
    /// Peer metadata uses this path so operational-only fields can remain
    /// available to topology code without becoming part of the MST snapshot
    /// hash contract. Rows retain Redb's ascending encoded-key order so callers
    /// can build ordered indexes without sorting the same data again.
    pub fn load_all_regs_into(
        &self,
        actives: &mut Vec<(C::Key, C::Reg)>,
        tombs: &mut Vec<(C::Key, TombstoneRecord)>,
    ) -> crate::Result<()> {
        actives.clear();
        tombs.clear();

        let r = self.begin_read()?;
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        let tomb_table = r.open_table(T::tombs()).map_err(into_store_error)?;

        {
            for row in values.iter().map_err(into_store_error)? {
                let (k, v) = row.map_err(into_store_error)?;
                let key = Self::decode_key(k.value())?;
                let reg = Self::decode_reg(v.value())?;
                actives.push((key, reg));
            }
        }

        {
            for row in tomb_table.iter().map_err(into_store_error)? {
                let (k, tombstone) = row.map_err(into_store_error)?;
                tombs.push((
                    Self::decode_key(k.value())?,
                    Self::decode_tombstone(tombstone.value())?,
                ));
            }
        }

        Ok(())
    }

    /// Visits durable snapshots without allocating a collection for maintenance callers.
    ///
    /// A read error stops the scan and is returned after any earlier callbacks have run.
    pub fn for_each_snapshot<F>(&self, f: F) -> crate::Result<()>
    where
        F: FnMut(C::Key, C::Snapshot),
    {
        let r = self.begin_read()?;
        self.for_each_snapshot_in(&r, f)
    }

    /// Reads this store from a shared database snapshot for checks that span several stores.
    pub fn for_each_snapshot_in<F>(
        &self,
        r: &crate::database::ReadTransaction<'_>,
        mut f: F,
    ) -> crate::Result<()>
    where
        F: FnMut(C::Key, C::Snapshot),
    {
        let values = r.open_table(T::values()).map_err(into_store_error)?;
        for row in values.iter().map_err(into_store_error)? {
            let (k, v) = row.map_err(into_store_error)?;
            let key = Self::decode_key(k.value())?;
            let reg = Self::decode_reg(v.value())?;
            f(
                key,
                C::snapshot_reg_at_version(&reg, self.current_root_schema_version()),
            );
        }

        Ok(())
    }

    /// Visit all tombstones using a single read transaction without building a Vec.
    ///
    /// This visits primary tombstone rows, not the tombstone index. Callers get
    /// full metadata so later maintenance code can inspect sequence, origin actor,
    /// and local observation time without doing a second lookup.
    pub fn for_each_tombstone<F>(&self, mut f: F) -> crate::Result<()>
    where
        F: FnMut(C::Key, TombstoneRecord),
    {
        let r = self.begin_read()?;
        let tombs = r.open_table(T::tombs()).map_err(into_store_error)?;
        for row in tombs.iter().map_err(into_store_error)? {
            let (k, tombstone) = row.map_err(into_store_error)?;
            f(
                Self::decode_key(k.value())?,
                Self::decode_tombstone(tombstone.value())?,
            );
        }

        Ok(())
    }

    /// Projects the current durable register into the snapshot used by component lookups.
    pub fn get_snapshot(&self, k: &C::Key) -> crate::Result<Option<C::Snapshot>> {
        let r = self.begin_read()?;
        let t = r.open_table(T::values()).map_err(into_store_error)?;
        let kb = Self::encode_key(k);
        match t.get(kb.as_slice()).map_err(into_store_error)? {
            Some(v) => {
                let reg = Self::decode_reg(v.value())?;
                Ok(Some(C::snapshot_reg_at_version(
                    &reg,
                    self.current_root_schema_version(),
                )))
            }
            None => Ok(None),
        }
    }

    /// Reads the stored register bytes so gossip can forward a committed write with its clock.
    pub fn get_register_bytes(&self, key: &C::Key) -> crate::Result<Option<Vec<u8>>> {
        let tx = self.begin_read()?;
        let values = tx.open_table(T::values()).map_err(into_store_error)?;
        let row = values
            .get(Self::encode_key(key).as_slice())
            .map_err(into_store_error)?;
        Ok(row.map(|row| row.value().to_vec()))
    }

    /// Reads the current raw register for key `k`, if present.
    ///
    /// Peer metadata readers need this to inspect values omitted from the tree snapshot.
    pub fn get_reg(&self, k: &C::Key) -> crate::Result<Option<C::Reg>> {
        let r = self.begin_read()?;
        let t = r.open_table(T::values()).map_err(into_store_error)?;
        let kb = Self::encode_key(k);
        match t.get(kb.as_slice()).map_err(into_store_error)? {
            Some(v) => Ok(Some(Self::decode_reg(v.value())?)),
            None => Ok(None),
        }
    }
}
