//! Durable CRDT registers and tombstones indexed by an in-memory Merkle Search Tree (MST).
//!
//! This module defines the shared store state, public types, and transaction helpers.
//! Reads and writes use Redb, tree maintenance repairs incomplete index updates, and
//! delta application and range synchronization exchange state between peers.
//!
//! Tombstones have two durable representations:
//! - `T::tombs()` is the primary `key -> TombstoneRecord` lookup used by sync,
//!   merge, rebuild, and range export.
//! - `T::tombstone_index()` records local observation times in origin and sequence
//!   order so garbage collection can stop at the first ineligible delete from each origin.
//!
//! Any code path that creates, replaces, or removes a tombstone must keep those
//! two tables in sync before updating the in-memory MST.

mod builder;
mod delta_application;
mod diagnostics;
mod garbage_collection;
mod merkle_tree;
mod range_sync;
mod reads;
mod tombstones;
mod writes;

#[cfg(test)]
mod tests;

pub use builder::StoreBuilder;
pub use delta_application::{DeltaApplySession, FinalizeStrategy};
pub use range_sync::compute_want_from_have;

use crate::adapter::RegAdapter;
use crate::codec::{TombstoneRecord, decode_tombstone_row, encode_tombstone_row};
use crate::error::Error;
use crate::table_set::TableSet;
use merkle_search_tree::MerkleSearchTree;
use merkle_search_tree::digest::Hasher as MstHasher;
use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};
use std::sync::{
    Arc,
    atomic::{AtomicU32, AtomicU64, Ordering},
};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Mutex, RwLock};

/// Default semantic root-schema version used until the caller commits a newer one.
const DEFAULT_ROOT_SCHEMA_VERSION: u32 = 1;

/// Value stored in each MST leaf.
///
/// Active leaves carry a CRDT snapshot. Deleted leaves carry the tombstone sequence and
/// origin actor so two same-sequence tombstones from different actors do not hash as equal
/// before their metadata has converged.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq)]
pub enum Entry<S> {
    Active(S),
    Deleted { ts: u64, origin_actor: Vec<u8> },
}

/// List of `(Key, Snapshot)` pairs.
pub type Snapshots<K, S> = Vec<(K, S)>;

/// List of `(Key, Reg)` pairs.
pub type Registers<K, R> = Vec<(K, R)>;

/// List of `(Key, tombstone metadata)` pairs.
pub type Tombstones<K> = Vec<(K, TombstoneRecord)>;

/// List of `(origin actor bytes, highest safely pruned tombstone sequence)` pairs.
pub type TombstonePruneFrontiers = Vec<(Vec<u8>, u64)>;

/// Tuple of `(Snapshots, Tombstones)` returned by bulk loaders.
pub type SnapshotsAndTombs<K, S> = (Snapshots<K, S>, Tombstones<K>);

/// Tuple of `(Registers, Tombstones)` returned by delta exporters.
pub type RegistersAndTombs<K, R> = (Registers<K, R>, Tombstones<K>);

impl<S> Hash for Entry<S>
where
    S: Hash,
{
    /// Tags active and deleted leaves separately to keep values distinct from deletion metadata.
    fn hash<H: Hasher>(&self, state: &mut H) {
        match self {
            Entry::Active(s) => {
                state.write_u8(0);
                s.hash(state);
            }
            Entry::Deleted { ts, origin_actor } => {
                state.write_u8(1);
                state.write_u64(*ts);
                origin_actor.hash(state);
            }
        }
    }
}

/// Inclusive MST key bounds with a page digest for summaries or no digest for requests.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct PageDigestRange {
    pub start: Vec<u8>,
    pub end: Vec<u8>,
    pub hash: Vec<u8>,
}

/// Semantic digest for one durable row within an MST page range.
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct RowDigest {
    /// Raw encoded row key used to match the same record on another peer.
    pub key: Vec<u8>,
    /// Digest of the versioned MST entry, excluding metadata omitted from roots.
    pub digest: [u8; 16],
}

/// In-memory Merkle Search Tree keyed by CRDT register keys for a given adapter.
type InMemoryMerkleSearchTree<C, H> =
    MerkleSearchTree<<C as RegAdapter>::Key, Entry<<C as RegAdapter>::Snapshot>, H>;

/// Shared handle to the in-memory MST guarded by a Tokio `RwLock`.
type SharedInMemoryMerkleSearchTree<C, H> = Arc<RwLock<InMemoryMerkleSearchTree<C, H>>>;

/// Stores durable CRDT registers and deletions with a Merkle tree for peer synchronization.
///
/// `C` defines register merging and snapshots, `H` hashes tree entries, and `T` selects
/// the Redb tables that isolate this replicated domain from other stores.
pub struct CrdtMstStore<C, H, T>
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
    hasher: H,
    mst: SharedInMemoryMerkleSearchTree<C, H>,
    // Serializes each durable mutation with the MST update/rebuild that makes
    // the anti-entropy root reflect that durable state. Redb already serializes
    // write transactions. This lock also covers the in-memory index update after commit.
    write_lock: Mutex<()>,
    // Remembers where the last GC batch stopped so a busy origin cannot fill every batch.
    next_tombstone_gc_origin: parking_lot::Mutex<Vec<u8>>,
    root_schema_version: AtomicU32,
    change_clock: AtomicU64,
    // Zero forces a rebuild. Other values identify the store generation represented by the MST.
    indexed_change_clock: AtomicU64,
    // Recovery invalidates every domain, including indexes whose own rows were not being written.
    indexed_database_generation: AtomicU64,
    preserve_local_tombs: bool,
    _tables: std::marker::PhantomData<T>,
}

/// Converts storage and decoding failures into the store's shared error type.
#[inline]
fn into_store_error<E: Into<Error>>(e: E) -> Box<Error> {
    Box::new(e.into())
}

/// Returns the current wall-clock time as Unix milliseconds for local GC metadata.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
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
    /// Uses the domain adapter's register format for durable rows and sync payloads.
    #[inline]
    fn encode_reg(r: &C::Reg) -> crate::Result<Vec<u8>> {
        C::encode_reg(r)
    }

    /// Decodes a durable register before merging it or projecting a tree snapshot.
    #[inline]
    fn decode_reg(bytes: &[u8]) -> crate::Result<C::Reg> {
        C::decode_reg(bytes)
    }

    /// Encodes a logical key for Redb lookups and range synchronization.
    #[inline]
    fn encode_key(k: &C::Key) -> Vec<u8> {
        C::key_to_bytes(k)
    }

    /// Restores a logical key when stored rows are read or used to rebuild the tree.
    #[inline]
    fn decode_key(bytes: &[u8]) -> crate::Result<C::Key> {
        C::key_from_bytes(bytes).map_err(into_store_error)
    }

    /// Encodes deletion metadata in the durable format shared with peer synchronization.
    #[inline]
    fn encode_tombstone(record: &TombstoneRecord) -> crate::Result<Vec<u8>> {
        encode_tombstone_row(record)
    }

    /// Decodes deletion metadata for tree repair, synchronization, and garbage collection.
    #[inline]
    fn decode_tombstone(bytes: &[u8]) -> crate::Result<TombstoneRecord> {
        decode_tombstone_row(bytes)
    }

    /// Reads through the shared database owner, which recovers invalidated Redb handles.
    fn begin_read(&self) -> crate::Result<crate::database::ReadTransaction<'_>> {
        self.db.begin_read().map_err(into_store_error)
    }

    /// Opens a write only after the shared database has a usable recovered handle.
    fn begin_write(&self) -> crate::Result<crate::database::WriteTransaction<'_>> {
        self.db.begin_write().map_err(into_store_error)
    }

    /// Invalidates cached views immediately after a durable mutation, before any await.
    ///
    /// The database owner separately invalidates every domain after an uncertain commit.
    fn commit_store_write(
        &self,
        transaction: crate::database::WriteTransaction<'_>,
        changed: bool,
    ) -> crate::Result<()> {
        let result = transaction.commit().map_err(into_store_error);
        if changed && result.is_ok() {
            self.advance_change_clock();
        }

        result
    }

    /// Advances the domain generation after a changed transaction commits successfully.
    #[inline]
    fn advance_change_clock(&self) {
        self.change_clock.fetch_add(1, Ordering::Release);
    }

    /// Identify the actor that records local CRDT writes in this store.
    pub fn local_actor(&self) -> &C::Actor {
        &self.actor
    }

    /// Lets component caches detect domain writes and recovery of the shared database.
    pub fn change_clock(&self) -> u64 {
        self.change_clock.load(Ordering::Acquire) + self.db.generation()
    }

    /// Identifies database recovery separately from ordinary writes for mutable component caches.
    pub fn database_generation(&self) -> u64 {
        self.db.generation()
    }

    /// Coordinates recovery before components reload state that they also maintain in memory.
    pub async fn recover_database(&self) -> crate::Result<()> {
        self.db.recover().await.map_err(into_store_error)
    }
}
