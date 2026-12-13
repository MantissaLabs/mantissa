//! Shared stores, adapters, and fault injection for the store regression tests.

mod deletion_recovery;
mod delta_application;
mod garbage_collection;
mod range_sync;
mod reads_and_writes;
mod recovery;
mod tombstones;

use super::*;
use crate::adapter::{RegAdapter, StoreMvRegAdapterSorted};
use crate::codec::{MvRegStoreCodec, StoreRegisterCodec, StoreValueCodec, TombstoneRecord};
use crate::gc::{GcBarrier, StoreGcPolicy, StoreGcReport};
use crate::hash::XXHash128;
use crate::mvreg::{MvReg, MvRegEntry, MvRegSnapshot, VectorClock};
use crate::uuid_key::UuidKey;
use merkle_search_tree::builder::Builder;
use redb::{BackendError, StorageBackend, backends::InMemoryBackend};
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use tempfile::TempDir;
use uuid::Uuid;

/// Injects read and commit failures without affecting fixture setup.
#[derive(Debug, Default)]
struct FaultInjectingBackend {
    inner: Arc<InMemoryBackend>,
    fail_reads: Arc<AtomicBool>,
    fail_sync: Arc<AtomicBool>,
}

impl StorageBackend for FaultInjectingBackend {
    /// Preserves the backing length while failures are limited to reads.
    fn len(&self) -> Result<u64, BackendError> {
        self.inner.len()
    }

    /// Returns the injected read error once the scan callback enables failures.
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        if self.fail_reads.load(Ordering::Relaxed) {
            return Err(io::Error::other("injected storage read failure").into());
        }

        self.inner.read(offset, out)
    }

    /// Allows fixture setup to resize the backing database.
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.inner.set_len(len)
    }

    /// Fails commit synchronization after the test has populated the database.
    fn sync_data(&self) -> Result<(), BackendError> {
        if self.fail_sync.load(Ordering::Relaxed) {
            return Err(io::Error::other("injected storage sync failure").into());
        }

        self.inner.sync_data()
    }

    /// Writes fixture rows without injecting failures.
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.inner.write(offset, data)
    }
}

/// Isolates the primary fixture domain in the temporary database.
struct TestTables;
impl TableSet for TestTables {
    const VALUES: &'static str = "values";
    const TOMBS: &'static str = "tombs";
    const TOMBS_BY_OBSERVED: &'static str = "tombs_by_observed";
    const META: &'static str = "meta";
}

/// Exercises recovery of multiple stores that share one database handle.
struct SecondDomainTables;

impl TableSet for SecondDomainTables {
    const VALUES: &'static str = "other_values";
    const TOMBS: &'static str = "other_tombs";
    const TOMBS_BY_OBSERVED: &'static str = "other_tombs_by_observed";
    const META: &'static str = "other_meta";
}

/// Retains fixture bytes across recovery while allowing independent read and commit faults.
fn database_with_storage_faults(
    fail_reads: Arc<AtomicBool>,
    fail_sync: Arc<AtomicBool>,
    cache_bytes: usize,
) -> Arc<crate::database::Database> {
    let backend = Arc::new(InMemoryBackend::default());
    Arc::new(
        crate::database::Database::with_backend_factory(
            move || {
                Ok(FaultInjectingBackend {
                    inner: backend.clone(),
                    fail_reads: fail_reads.clone(),
                    fail_sync: fail_sync.clone(),
                })
            },
            cache_bytes,
        )
        .unwrap(),
    )
}

type Adapter = StoreMvRegAdapterSorted<UuidKey, String, Uuid>;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct VersionedValue {
    name: String,
    alias: String,
}

impl StoreValueCodec for VersionedValue {
    /// Preserves both fixture fields so schema projections can omit aliases without losing data.
    fn encode_store_value(&self) -> crate::Result<Vec<u8>> {
        let name = self.name.as_bytes();
        let alias = self.alias.as_bytes();
        let mut encoded = Vec::with_capacity(8 + name.len() + alias.len());
        encoded.extend_from_slice(&(name.len() as u32).to_le_bytes());
        encoded.extend_from_slice(name);
        encoded.extend_from_slice(&(alias.len() as u32).to_le_bytes());
        encoded.extend_from_slice(alias);
        Ok(encoded)
    }

    /// Restores both fixture fields and rejects malformed rows during schema projection tests.
    fn decode_store_value(bytes: &[u8]) -> crate::Result<Self> {
        let (name, rest) = read_string_field(bytes, "name")?;
        let (alias, rest) = read_string_field(rest, "alias")?;
        if !rest.is_empty() {
            return Err(Box::new(Error::Other(
                "versioned value payload has trailing bytes".to_string(),
            )));
        }
        Ok(Self { name, alias })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct VersionedProjection {
    name: String,
    alias: Option<String>,
}

struct VersionedAdapter;

impl RegAdapter for VersionedAdapter {
    type Key = UuidKey;
    type Actor = Uuid;
    type Reg = MvReg<VersionedValue, Uuid>;
    type Value = VersionedValue;
    type Snapshot = MvRegSnapshot<VersionedProjection>;

    /// Records fixture writes with causal history so tests exercise ordinary register merging.
    fn upsert_reg(current: Option<Self::Reg>, actor: &Self::Actor, v: Self::Value) -> Self::Reg {
        let mut reg = current.unwrap_or_default();
        reg.write(*actor, v);
        reg
    }

    /// Projects fixture registers into the values used by the default synchronization root.
    fn snapshot_reg(reg: &Self::Reg) -> Self::Snapshot {
        Self::snapshot_reg_at_version(reg, 1)
    }

    /// Includes aliases only in the newer schema to exercise negotiated root projections.
    fn snapshot_reg_at_version(reg: &Self::Reg, root_schema_version: u32) -> Self::Snapshot {
        let values = reg
            .read_values()
            .into_iter()
            .map(|value| VersionedProjection {
                name: value.name,
                alias: (root_schema_version >= 2).then_some(value.alias),
            })
            .collect::<Vec<_>>();
        MvRegSnapshot::from_unsorted(values)
    }

    /// Uses UUID ordering for fixture table scans and tree range comparisons.
    fn key_to_bytes(k: &Self::Key) -> Vec<u8> {
        k.as_ref().to_vec()
    }

    /// Restores fixture UUID keys when rebuilding the tree from durable rows.
    fn key_from_bytes(b: &[u8]) -> std::io::Result<Self::Key> {
        UuidKey::try_from(b).map_err(Into::into)
    }

    /// Preserves fixture actor identity in tombstones exchanged between stores.
    fn actor_to_bytes(actor: &Self::Actor) -> Vec<u8> {
        actor.as_bytes().to_vec()
    }

    /// Restores fixture actor identities from encoded register metadata.
    fn actor_from_bytes(bytes: &[u8]) -> std::io::Result<Self::Actor> {
        Uuid::from_slice(bytes).map_err(|error| std::io::Error::other(error.to_string()))
    }

    /// Uses the production register codec so fixture deltas match durable storage encoding.
    fn encode_reg(reg: &Self::Reg) -> crate::Result<Vec<u8>> {
        MvRegStoreCodec::<VersionedValue, Uuid>::encode_store_reg(reg)
    }

    /// Reads fixture registers through the production codec during rebuilds and delta merges.
    fn decode_reg(bytes: &[u8]) -> crate::Result<Self::Reg> {
        MvRegStoreCodec::<VersionedValue, Uuid>::decode_store_reg(bytes)
    }

    /// Preserves causal history when delayed fixture registers arrive through synchronization.
    fn merge_regs(current: Option<Self::Reg>, incoming: Self::Reg) -> Self::Reg {
        match current {
            Some(mut current) => {
                current.merge(incoming);
                current
            }
            None => incoming,
        }
    }
}

struct CompactingAdapter;

impl RegAdapter for CompactingAdapter {
    type Key = UuidKey;
    type Actor = Uuid;
    type Reg = MvReg<String, Uuid>;
    type Value = String;
    type Snapshot = MvRegSnapshot<String>;

    /// Records fixture writes with causal history so tests exercise ordinary register merging.
    fn upsert_reg(current: Option<Self::Reg>, actor: &Self::Actor, v: Self::Value) -> Self::Reg {
        let mut reg = current.unwrap_or_default();
        reg.write(*actor, v);
        reg
    }

    /// Projects fixture registers into the values used by the default synchronization root.
    fn snapshot_reg(reg: &Self::Reg) -> Self::Snapshot {
        reg.snapshot()
    }

    /// Uses UUID ordering for fixture table scans and tree range comparisons.
    fn key_to_bytes(k: &Self::Key) -> Vec<u8> {
        k.as_ref().to_vec()
    }

    /// Restores fixture UUID keys when rebuilding the tree from durable rows.
    fn key_from_bytes(b: &[u8]) -> std::io::Result<Self::Key> {
        UuidKey::try_from(b).map_err(Into::into)
    }

    /// Preserves fixture actor identity in tombstones exchanged between stores.
    fn actor_to_bytes(actor: &Self::Actor) -> Vec<u8> {
        actor.as_bytes().to_vec()
    }

    /// Restores fixture actor identities from encoded register metadata.
    fn actor_from_bytes(bytes: &[u8]) -> std::io::Result<Self::Actor> {
        Uuid::from_slice(bytes).map_err(|error| std::io::Error::other(error.to_string()))
    }

    /// Uses the production register codec so fixture deltas match durable storage encoding.
    fn encode_reg(reg: &Self::Reg) -> crate::Result<Vec<u8>> {
        MvRegStoreCodec::<String, Uuid>::encode_store_reg(reg)
    }

    /// Reads fixture registers through the production codec during rebuilds and delta merges.
    fn decode_reg(bytes: &[u8]) -> crate::Result<Self::Reg> {
        MvRegStoreCodec::<String, Uuid>::decode_store_reg(bytes)
    }

    /// Keeps the adapter-selected values and causal history needed to reject stale fixture deltas.
    fn compact_reg(mut reg: Self::Reg, max_values: usize) -> crate::Result<Option<Self::Reg>> {
        Ok(reg
            .compact_with(max_values, |entry| entry.value().clone())
            .then_some(reg))
    }

    /// Preserves causal history when delayed fixture registers arrive through synchronization.
    fn merge_regs(current: Option<Self::Reg>, incoming: Self::Reg) -> Self::Reg {
        match current {
            Some(mut current) => {
                current.merge(incoming);
                current
            }
            None => incoming,
        }
    }
}

/// Creates an isolated durable database and keeps its temporary directory alive for the test.
fn temp_db() -> (TempDir, Arc<crate::database::Database>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mst.redb");
    (
        dir,
        Arc::new(crate::database::Database::create(path).unwrap()),
    )
}

/// Builds ordered UUID keys so range and pruning assertions have deterministic inputs.
fn key(n: u8) -> UuidKey {
    let mut bytes = [0u8; 16];
    bytes[15] = n;
    UuidKey::try_from(&bytes[..]).unwrap()
}

/// Builds one inclusive test range from deterministic UUID keys.
fn key_range(start: u8, end: u8) -> PageDigestRange {
    PageDigestRange {
        start: <Adapter as RegAdapter>::key_to_bytes(&key(start)),
        end: <Adapter as RegAdapter>::key_to_bytes(&key(end)),
        hash: Vec::new(),
    }
}

/// Builds stable actor identities for reproducible register and tombstone comparisons.
fn actor(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

/// Defines causal history explicitly when testing concurrent or stale register values.
fn clock(actor: Uuid, counter: u64) -> VectorClock<Uuid> {
    let mut clock = VectorClock::new();
    clock.apply(actor, counter);
    clock
}

/// Pairs a fixture value with causal history for merge and compaction assertions.
fn reg_entry(actor: Uuid, counter: u64, value: &str) -> MvRegEntry<String, Uuid> {
    MvRegEntry::new(clock(actor, counter), value.to_string())
}

/// Assembles concurrent values without local writes so tests control merge ordering.
fn concurrent_reg(values: &[(u128, u64, &str)]) -> MvReg<String, Uuid> {
    let entries = values
        .iter()
        .map(|(actor_id, counter, value)| reg_entry(actor(*actor_id), *counter, value))
        .collect::<Vec<_>>();
    MvReg::from_entries(entries)
}

/// Limits pruning work and retention while leaving register compaction disabled.
fn tombstone_gc_policy(retention_ms: u64, batch_limit: usize) -> StoreGcPolicy {
    StoreGcPolicy {
        tombstone_min_retention_ms: retention_ms,
        tombstone_batch_limit: batch_limit,
        mvreg_batch_limit: 0,
        mvreg_max_values: None,
    }
}

/// Enables bounded register compaction without allowing tombstone pruning.
fn mvreg_compaction_policy(max_values: usize, batch_limit: usize) -> StoreGcPolicy {
    StoreGcPolicy {
        tombstone_min_retention_ms: 0,
        tombstone_batch_limit: 0,
        mvreg_batch_limit: batch_limit,
        mvreg_max_values: Some(max_values),
    }
}

/// Supplies a controlled peer convergence cutoff for tombstone pruning assertions.
fn tombstone_gc_barrier(safe_observed_before_unix_ms: u64) -> GcBarrier {
    GcBarrier {
        safe_observed_before_unix_ms,
        active_peer_count: 1,
        root_schema_version: DEFAULT_ROOT_SCHEMA_VERSION,
    }
}

/// Rejects truncated fixture fields so malformed rows cannot produce partial schema snapshots.
fn read_string_field<'a>(bytes: &'a [u8], field: &str) -> crate::Result<(String, &'a [u8])> {
    if bytes.len() < 4 {
        return Err(Box::new(Error::Other(format!(
            "versioned value {field} length is missing"
        ))));
    }
    let len = u32::from_le_bytes(bytes[0..4].try_into().expect("length width")) as usize;
    let end = 4usize.saturating_add(len);
    if bytes.len() < end {
        return Err(Box::new(Error::Other(format!(
            "versioned value {field} is truncated"
        ))));
    }
    let value = String::from_utf8(bytes[4..end].to_vec()).map_err(|error| {
        Box::new(Error::Other(format!(
            "versioned value {field} is not valid UTF-8: {error}"
        )))
    })?;
    Ok((value, &bytes[end..]))
}
