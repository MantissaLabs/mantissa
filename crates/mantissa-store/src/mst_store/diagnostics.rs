//! Optional dumps of Merkle roots, page ranges, and the bytes used to hash leaves.

use super::{CrdtMstStore, Entry};
use crate::adapter::RegAdapter;
use crate::table_set::TableSet;
use merkle_search_tree::digest::Hasher as MstHasher;
use std::{hash::Hash, io};
use tracing::debug;

/// Records leaf hashing input so diagnostics can compare the bytes hashed on different nodes.
#[derive(Default, Clone)]
struct LeafHashBytes(Vec<u8>);

impl LeafHashBytes {
    /// Exposes the recorded input for encoding in a diagnostic dump.
    #[inline]
    fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl std::hash::Hasher for LeafHashBytes {
    /// Retains every byte written by a leaf's `Hash` implementation.
    fn write(&mut self, bytes: &[u8]) {
        self.0.extend_from_slice(bytes);
    }

    /// Supplies the required return value because diagnostics consume the recorded bytes.
    fn finish(&self) -> u64 {
        0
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
    /// Logs the repaired tree root when `CRDT_STORE_DEBUG_DUMP` enables diagnostics.
    pub async fn debug_dump_root(&self, label: &str) {
        if std::env::var_os("CRDT_STORE_DEBUG_DUMP").is_some() {
            match self.root_hex().await {
                Ok(hex) => debug!(target: "merkle search tree", "{label}: root={hex}"),
                Err(error) => {
                    debug!(target: "merkle search tree", "{label}: root unavailable: {error}")
                }
            }
        } else {
            let _ = label;
        }
    }

    /// Logs a bounded set of tree pages to help compare synchronization state between peers.
    pub async fn debug_dump_ranges(&self, label: &str, limit: usize) {
        if std::env::var_os("CRDT_STORE_DEBUG_DUMP").is_some() {
            let mut t = match self.lock_mst_for_write().await {
                Ok(tree) => tree,
                Err(error) => {
                    debug!(target: "merkle search tree", "{label}: ranges unavailable: {error}");
                    return;
                }
            };
            let _ = t.root_hash();
            let prs = t.serialise_page_ranges().unwrap_or_default();

            debug!(target: "merkle search tree", "{label}: {} ranges", prs.len());
            for (i, pr) in prs.iter().take(limit).enumerate() {
                let s = C::key_to_bytes(pr.start());
                let e = C::key_to_bytes(pr.end());
                let h = pr.hash().as_ref();
                debug!(
                    target: "merkle search tree",
                    "  [{:03}] start={:02X?} end={:02X?} hash={:02X?}",
                    i,
                    &s[..std::cmp::min(6, s.len())],
                    &e[..std::cmp::min(6, e.len())],
                    &h[..std::cmp::min(6, h.len())],
                );
            }
        } else {
            let _ = (label, limit);
        }
    }

    /// Prints leaf hashing input when diagnosing roots that differ between peers.
    #[allow(dead_code)]
    pub fn debug_dump_leaf_bytes_from_store(&self) -> io::Result<()> {
        if std::env::var_os("CRDT_STORE_DEBUG_DUMP").is_some() {
            let (actives, tombs) = self.load_all()?;

            println!("[LEAVES] actives:");
            for (k, snap) in actives {
                let mut sink = LeafHashBytes::default();
                Entry::Active(snap).hash(&mut sink);
                use base64::Engine as _;
                println!(
                    "  key={:?} bytes(base64)={}",
                    k.as_ref(),
                    base64::engine::general_purpose::STANDARD.encode(sink.as_slice()),
                );
            }

            println!("[LEAVES] tombstones:");
            for (k, tombstone) in tombs {
                let mut sink = LeafHashBytes::default();
                let e: Entry<C::Snapshot> = Self::deleted_entry(&tombstone);
                e.hash(&mut sink);
                use base64::Engine as _;
                println!(
                    "  key={:?} bytes(base64)={}",
                    k.as_ref(),
                    base64::engine::general_purpose::STANDARD.encode(sink.as_slice()),
                );
            }
            Ok(())
        } else {
            Ok(())
        }
    }
}
