use crate::gossip::Message;
use crate::gpu::{GpuCapabilities, GpuCapacity, gpu_platform, gpu_runtime_status};
use crate::store::replicated::scheduler_digests::SchedulerDigestStore;
use crate::workload::model::ExecutionPlatform;
use anyhow::{Result as AnyhowResult, anyhow};
use async_channel::{Receiver, Sender};
use capnp::Error;
use mantissa_client::gpu::{ComputeCapability, GpuRequest};
use mantissa_protocol::scheduling::{scheduler_digest, scheduler_digest_event};
use mantissa_store::codec::StoreValueCodec;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tracing::warn;
use uuid::Uuid;

use super::{GpuDeviceState, SchedulerSnapshot, SlotState};

/// Compact per-node scheduler state replicated for shortlist selection.
/// Field order defines the canonical rank used by gossip and store compaction.
/// A newer snapshot wins, then a later observation, then the capacity fields.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SchedulerDigestValue {
    pub snapshot_version: u64,
    pub updated_at_unix_ms: u64,
    pub free_slot_count: u32,
    pub free_cpu_millis: u64,
    pub free_memory_bytes: u64,
    pub largest_free_slot_cpu_millis: u64,
    pub largest_free_slot_memory_bytes: u64,
    pub gpu_capacity: Vec<GpuCapacity>,
    pub gpu_runtime_ready: bool,
    pub node_id: Uuid,
}

impl SchedulerDigestValue {
    /// Exclude Docker devices when the container toolkit is unavailable.
    pub(crate) fn available_gpus(&self) -> impl Iterator<Item = &GpuCapacity> {
        self.gpu_capacity
            .iter()
            .filter(|group| group.platform == ExecutionPlatform::MicroVm || self.gpu_runtime_ready)
    }

    /// Reject a peer whose free devices cannot meet all requirements together.
    pub(crate) fn can_supply(&self, platform: ExecutionPlatform, request: &GpuRequest) -> bool {
        GpuCapacity::can_supply(self.available_gpus(), platform, request)
    }

    /// Count all free devices for diagnostics and coarse peer ranking.
    pub(crate) fn free_gpu_count(&self) -> u32 {
        self.gpu_capacity
            .iter()
            .fold(0u32, |total, group| total.saturating_add(group.count))
    }

    /// Builds one digest from the current scheduler snapshot for shortlist selection.
    pub fn from_snapshot(node_id: Uuid, snapshot: &SchedulerSnapshot) -> Self {
        let mut free_slot_count = 0u32;
        let mut free_cpu_millis = 0u64;
        let mut free_memory_bytes = 0u64;
        let mut largest_free_slot_cpu_millis = 0u64;
        let mut largest_free_slot_memory_bytes = 0u64;

        for slot in &snapshot.slots {
            if !matches!(slot.state, SlotState::Free) {
                continue;
            }

            free_slot_count = free_slot_count.saturating_add(1);
            free_cpu_millis = free_cpu_millis.saturating_add(slot.capacity.cpu_millis);
            free_memory_bytes = free_memory_bytes.saturating_add(slot.capacity.memory_bytes);
            largest_free_slot_cpu_millis =
                largest_free_slot_cpu_millis.max(slot.capacity.cpu_millis);
            largest_free_slot_memory_bytes =
                largest_free_slot_memory_bytes.max(slot.capacity.memory_bytes);
        }

        let mut groups = std::collections::BTreeMap::new();
        let mut has_oci = false;
        for device in &snapshot.gpu_devices {
            if device.state != GpuDeviceState::Free {
                continue;
            }

            let platform = gpu_platform(&device.device_id);
            has_oci |= platform == ExecutionPlatform::Oci;
            *groups
                .entry((platform, &device.capabilities))
                .or_insert(0u32) += 1;
        }

        let gpu_capacity = groups
            .into_iter()
            .map(|((platform, capabilities), count)| GpuCapacity {
                platform,
                capabilities: capabilities.clone(),
                count,
            })
            .collect();

        Self {
            node_id,
            snapshot_version: snapshot.version,
            updated_at_unix_ms: current_unix_ms(),
            free_slot_count,
            free_cpu_millis,
            free_memory_bytes,
            largest_free_slot_cpu_millis,
            largest_free_slot_memory_bytes,
            gpu_capacity,
            gpu_runtime_ready: !has_oci || gpu_runtime_status().is_ready(),
        }
    }
}

impl StoreValueCodec for SchedulerDigestValue {
    /// Encodes one scheduler digest as the stable Cap'n Proto store value.
    fn encode_store_value(&self) -> mantissa_store::Result<Vec<u8>> {
        let mut message = capnp::message::Builder::new_default();
        write_scheduler_digest(message.init_root::<scheduler_digest::Builder>(), self);
        Ok(capnp::serialize::write_message_to_words(&message))
    }

    /// Decodes one scheduler digest from the stable Cap'n Proto store value.
    fn decode_store_value(bytes: &[u8]) -> mantissa_store::Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let reader =
            capnp::serialize::read_message(&mut cursor, capnp::message::ReaderOptions::new())
                .map_err(store_codec_error)?;
        let digest = reader
            .get_root::<scheduler_digest::Reader>()
            .map_err(store_codec_error)?;
        read_scheduler_digest(digest).map_err(store_codec_error)
    }
}

/// Converts scheduler store-codec errors into the CRDT store error type.
fn store_codec_error<E: std::fmt::Display>(error: E) -> Box<mantissa_store::error::Error> {
    Box::new(mantissa_store::error::Error::Other(format!(
        "scheduler digest store codec error: {error}"
    )))
}

/// Gossip event carrying one compact scheduler digest mutation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulerDigestEvent {
    Upsert(Box<SchedulerDigestValue>),
    Remove(Uuid),
}

/// Local cache view of one replicated scheduler digest together with its ingest time.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedSchedulerDigest {
    pub digest: SchedulerDigestValue,
    pub observed_at_unix_ms: u64,
}

/// Storage-backed access layer for scheduler digest rows.
#[derive(Clone)]
pub struct SchedulerDigestRegistry {
    store: SchedulerDigestStore,
    observed_at_unix_ms: Arc<Mutex<HashMap<Uuid, u64>>>,
}

impl SchedulerDigestRegistry {
    /// Builds the registry from the underlying replicated digest store.
    pub fn new(store: SchedulerDigestStore) -> Self {
        Self {
            store,
            observed_at_unix_ms: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Upserts one node-local scheduler digest into the replicated store.
    pub async fn upsert(&self, value: SchedulerDigestValue) -> AnyhowResult<()> {
        let _ = self.upsert_if_newer(value).await?;
        Ok(())
    }

    /// Upserts one scheduler digest when it is newer than the current canonical row.
    async fn upsert_if_newer(&self, value: SchedulerDigestValue) -> AnyhowResult<bool> {
        let node_id = value.node_id;
        if let Some(current) = self.get(node_id)? {
            if scheduler_digest_state_matches(&value, &current) {
                // Timestamp-only digest observations only refresh local ingest time. Writing them
                // would create another actor-local MVReg version and move the digest MST root.
                self.record_observed_now(node_id);
                return Ok(false);
            }

            if value <= current {
                // Older digest gossip only refreshes local observation time. Writing it would
                // create another actor-local MVReg version and move the scheduler digest MST.
                self.record_observed_now(node_id);
                return Ok(false);
            }
        }

        self.store
            .upsert(&mantissa_store::uuid_key::UuidKey::from(node_id), value)
            .await
            .map_err(|e| anyhow!("scheduler digest upsert failed: {e}"))?;
        self.record_observed_now(node_id);
        Ok(true)
    }

    /// Removes one scheduler digest row from the replicated store.
    pub async fn remove(&self, node_id: Uuid) -> AnyhowResult<()> {
        self.store
            .remove(&mantissa_store::uuid_key::UuidKey::from(node_id))
            .await
            .map_err(|e| anyhow!("scheduler digest remove failed: {e}"))?;
        self.clear_observed(node_id);
        Ok(())
    }

    /// Reads the canonical digest for one node identifier.
    pub fn get(&self, node_id: Uuid) -> AnyhowResult<Option<SchedulerDigestValue>> {
        let key = mantissa_store::uuid_key::UuidKey::from(node_id);
        let snapshot = self
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow!("scheduler digest lookup failed: {e}"))?;
        Ok(snapshot.and_then(|values| values.as_slice().iter().max().cloned()))
    }

    /// Reads the canonical digest for one node together with the local ingest timestamp.
    pub fn get_observed(&self, node_id: Uuid) -> AnyhowResult<Option<ObservedSchedulerDigest>> {
        let Some(digest) = self.get(node_id)? else {
            return Ok(None);
        };
        Ok(Some(ObservedSchedulerDigest {
            observed_at_unix_ms: self.observed_at(node_id),
            digest,
        }))
    }

    /// Lists every canonical scheduler digest currently known in the replicated store.
    pub fn list(&self) -> AnyhowResult<Vec<SchedulerDigestValue>> {
        let (entries, _) = self
            .store
            .load_all()
            .map_err(|e| anyhow!("scheduler digest load_all failed: {e}"))?;

        let mut values = Vec::with_capacity(entries.len());
        for (_key, snapshot) in entries {
            if let Some(value) = snapshot.as_slice().iter().max().cloned() {
                values.push(value);
            }
        }

        values.sort_by_key(|value| value.node_id);
        Ok(values)
    }

    /// Lists every canonical scheduler digest currently known together with local ingest times.
    pub fn list_observed(&self) -> AnyhowResult<Vec<ObservedSchedulerDigest>> {
        let mut values = Vec::new();
        for digest in self.list()? {
            let node_id = digest.node_id;
            values.push(ObservedSchedulerDigest {
                observed_at_unix_ms: self.observed_at(node_id),
                digest,
            });
        }
        Ok(values)
    }

    /// Records one local observation timestamp for a digest row.
    fn record_observed_now(&self, node_id: Uuid) {
        let now_unix_ms = current_unix_ms();
        let mut guard = self.observed_at_unix_ms.lock();
        guard.insert(node_id, now_unix_ms);
    }

    /// Returns the local ingest timestamp for one digest row, seeding it lazily if absent.
    fn observed_at(&self, node_id: Uuid) -> u64 {
        let now_unix_ms = current_unix_ms();
        let mut guard = self.observed_at_unix_ms.lock();
        *guard.entry(node_id).or_insert(now_unix_ms)
    }

    /// Clears the local ingest timestamp when the digest row disappears.
    fn clear_observed(&self, node_id: Uuid) {
        let mut guard = self.observed_at_unix_ms.lock();
        guard.remove(&node_id);
    }
}

/// Publishes the local node's digest into storage and onto gossip after scheduler mutations.
#[derive(Clone)]
pub struct SchedulerDigestPublisher {
    registry: SchedulerDigestRegistry,
    gossip_tx: Sender<Message>,
    local_node_id: Uuid,
}

impl SchedulerDigestPublisher {
    /// Creates one publisher bound to the local digest registry and gossip queue.
    pub fn new(
        registry: SchedulerDigestRegistry,
        gossip_tx: Sender<Message>,
        local_node_id: Uuid,
    ) -> Self {
        Self {
            registry,
            gossip_tx,
            local_node_id,
        }
    }

    /// Publishes a fresh digest derived from the provided scheduler snapshot.
    pub async fn publish_from_snapshot(&self, snapshot: &SchedulerSnapshot) -> AnyhowResult<()> {
        let digest = SchedulerDigestValue::from_snapshot(self.local_node_id, snapshot);
        if !self.registry.upsert_if_newer(digest.clone()).await? {
            return Ok(());
        }

        self.gossip_tx
            .send(Message::SchedulerDigest {
                id: Uuid::new_v4(),
                event: SchedulerDigestEvent::Upsert(Box::new(digest)),
            })
            .await
            .map_err(|e| anyhow!("failed to enqueue scheduler digest gossip: {e}"))
    }
}

/// Applies inbound scheduler digest gossip to the local replicated digest store.
#[derive(Clone)]
pub struct SchedulerDigestReplicator {
    registry: SchedulerDigestRegistry,
    gossip_rx: Receiver<Message>,
}

impl SchedulerDigestReplicator {
    /// Creates one inbound replicator bound to the provided registry and gossip channel.
    pub fn new(registry: SchedulerDigestRegistry, gossip_rx: Receiver<Message>) -> Self {
        Self {
            registry,
            gossip_rx,
        }
    }

    /// Runs the inbound gossip loop and applies deduplicated scheduler digest events.
    pub async fn run(&self) {
        while let Ok(message) = self.gossip_rx.recv().await {
            let Message::SchedulerDigest { event, .. } = message else {
                continue;
            };

            if let Err(err) = self.apply_event(event).await {
                warn!(
                    target: "scheduler",
                    "failed to apply scheduler digest gossip event: {err:#}"
                );
            }
        }
    }

    /// Applies one decoded scheduler digest event to the local replicated store.
    async fn apply_event(&self, event: SchedulerDigestEvent) -> AnyhowResult<()> {
        match event {
            SchedulerDigestEvent::Upsert(value) => self.registry.upsert(*value).await?,
            SchedulerDigestEvent::Remove(node_id) => self.registry.remove(node_id).await?,
        }
        Ok(())
    }
}

/// Returns the node identifier affected by one scheduler digest event.
pub fn scheduler_digest_event_node_id(event: &SchedulerDigestEvent) -> Uuid {
    match event {
        SchedulerDigestEvent::Upsert(value) => value.node_id,
        SchedulerDigestEvent::Remove(node_id) => *node_id,
    }
}

/// Returns true when the candidate digest event should replace the retained event.
pub fn should_replace_scheduler_digest_event(
    current: &SchedulerDigestEvent,
    candidate: &SchedulerDigestEvent,
) -> bool {
    match (current, candidate) {
        (SchedulerDigestEvent::Remove(_), SchedulerDigestEvent::Upsert(_)) => false,
        (SchedulerDigestEvent::Upsert(_), SchedulerDigestEvent::Remove(_))
        | (SchedulerDigestEvent::Remove(_), SchedulerDigestEvent::Remove(_)) => true,
        (SchedulerDigestEvent::Upsert(current), SchedulerDigestEvent::Upsert(candidate)) => {
            !scheduler_digest_state_matches(candidate, current) && candidate > current
        }
    }
}

/// Serializes one scheduler digest value into the Cap'n Proto wire representation.
pub(crate) fn write_scheduler_digest(
    mut builder: scheduler_digest::Builder<'_>,
    value: &SchedulerDigestValue,
) {
    builder.set_node_id(value.node_id.as_bytes());
    builder.set_snapshot_version(value.snapshot_version);
    builder.set_updated_at_unix_ms(value.updated_at_unix_ms);
    builder.set_free_slot_count(value.free_slot_count);
    builder.set_free_cpu_millis(value.free_cpu_millis);
    builder.set_free_memory_bytes(value.free_memory_bytes);
    builder.set_largest_free_slot_cpu_millis(value.largest_free_slot_cpu_millis);
    builder.set_largest_free_slot_memory_bytes(value.largest_free_slot_memory_bytes);
    builder.set_gpu_runtime_ready(value.gpu_runtime_ready);

    if value.gpu_capacity.is_empty() {
        return;
    }

    let mut groups = builder.init_gpu_capacity(value.gpu_capacity.len() as u32);
    for (index, group) in value.gpu_capacity.iter().enumerate() {
        let mut entry = groups.reborrow().get(index as u32);
        entry.set_vfio(group.platform == ExecutionPlatform::MicroVm);
        entry.set_model(&group.capabilities.model);
        entry.set_memory_bytes(group.capabilities.memory_bytes);
        entry.set_compute_capability(String::from(group.capabilities.compute_capability));
        entry.set_count(group.count);
    }
}

/// Deserializes one scheduler digest value from the Cap'n Proto wire representation.
pub(crate) fn read_scheduler_digest(
    reader: scheduler_digest::Reader<'_>,
) -> std::result::Result<SchedulerDigestValue, Error> {
    // A summary cannot describe more devices than the worker can store.
    let mut remaining = super::codec::MAX_SCHEDULER_STORE_GPU_DEVICES;
    let mut gpu_capacity = Vec::new();
    for entry in reader.get_gpu_capacity()? {
        let model = entry.get_model()?.to_str()?;
        if model.len() > 128 || entry.get_count() == 0 || entry.get_count() > remaining {
            return Err(Error::failed("invalid GPU capacity group".into()));
        }

        remaining -= entry.get_count();
        gpu_capacity.push(GpuCapacity {
            platform: if entry.get_vfio() {
                ExecutionPlatform::MicroVm
            } else {
                ExecutionPlatform::Oci
            },
            capabilities: GpuCapabilities {
                model: model.to_owned(),
                memory_bytes: entry.get_memory_bytes(),
                compute_capability: ComputeCapability::read(entry.get_compute_capability()?)?,
            },
            count: entry.get_count(),
        });
    }

    Ok(SchedulerDigestValue {
        node_id: read_uuid(reader.get_node_id()?)?,
        snapshot_version: reader.get_snapshot_version(),
        updated_at_unix_ms: reader.get_updated_at_unix_ms(),
        free_slot_count: reader.get_free_slot_count(),
        free_cpu_millis: reader.get_free_cpu_millis(),
        free_memory_bytes: reader.get_free_memory_bytes(),
        largest_free_slot_cpu_millis: reader.get_largest_free_slot_cpu_millis(),
        largest_free_slot_memory_bytes: reader.get_largest_free_slot_memory_bytes(),
        gpu_capacity,
        gpu_runtime_ready: reader.get_gpu_runtime_ready(),
    })
}

/// Serializes one scheduler digest gossip event into the Cap'n Proto envelope.
pub(crate) fn write_scheduler_digest_event(
    mut builder: scheduler_digest_event::Builder<'_>,
    event: &SchedulerDigestEvent,
) -> std::result::Result<(), Error> {
    match event {
        SchedulerDigestEvent::Upsert(value) => {
            write_scheduler_digest(builder.reborrow().init_upsert(), value);
        }
        SchedulerDigestEvent::Remove(node_id) => {
            builder.set_remove(node_id.as_bytes());
        }
    }
    Ok(())
}

/// Deserializes one scheduler digest gossip event from the Cap'n Proto envelope.
pub(crate) fn read_scheduler_digest_event(
    reader: scheduler_digest_event::Reader<'_>,
) -> std::result::Result<SchedulerDigestEvent, Error> {
    match reader.which()? {
        scheduler_digest_event::Which::Upsert(Ok(value)) => Ok(SchedulerDigestEvent::Upsert(
            Box::new(read_scheduler_digest(value)?),
        )),
        scheduler_digest_event::Which::Upsert(Err(err)) => Err(err),
        scheduler_digest_event::Which::Remove(Ok(bytes)) => {
            Ok(SchedulerDigestEvent::Remove(read_uuid(bytes)?))
        }
        scheduler_digest_event::Which::Remove(Err(err)) => Err(err),
    }
}

/// Borrowed digest projection used for timestamp-only no-op checks.
///
/// The conversion intentionally destructures `SchedulerDigestValue` without `..`. Adding a new
/// field to `SchedulerDigestValue` will fail compilation here until we decide whether that field
/// participates in semantic equality.
#[derive(PartialEq)]
struct SchedulerDigestState<'a> {
    node_id: &'a Uuid,
    snapshot_version: &'a u64,
    free_slot_count: &'a u32,
    free_cpu_millis: &'a u64,
    free_memory_bytes: &'a u64,
    largest_free_slot_cpu_millis: &'a u64,
    largest_free_slot_memory_bytes: &'a u64,
    gpu_capacity: &'a [GpuCapacity],
    gpu_runtime_ready: &'a bool,
}

impl<'a> From<&'a SchedulerDigestValue> for SchedulerDigestState<'a> {
    /// Builds the borrowed semantic projection while explicitly excluding `updated_at_unix_ms`.
    fn from(value: &'a SchedulerDigestValue) -> Self {
        let SchedulerDigestValue {
            node_id,
            snapshot_version,
            updated_at_unix_ms: _,
            free_slot_count,
            free_cpu_millis,
            free_memory_bytes,
            largest_free_slot_cpu_millis,
            largest_free_slot_memory_bytes,
            gpu_capacity,
            gpu_runtime_ready,
        } = value;

        Self {
            node_id,
            snapshot_version,
            free_slot_count,
            free_cpu_millis,
            free_memory_bytes,
            largest_free_slot_cpu_millis,
            largest_free_slot_memory_bytes,
            gpu_capacity,
            gpu_runtime_ready,
        }
    }
}

/// Returns true when two scheduler digests carry the same capacity/readiness state.
///
/// `updated_at_unix_ms` is excluded so timestamp-only refreshes do not create a fresh MVReg actor
/// version, move the scheduler digest MST root, or publish another digest gossip event.
fn scheduler_digest_state_matches(
    left: &SchedulerDigestValue,
    right: &SchedulerDigestValue,
) -> bool {
    SchedulerDigestState::from(left) == SchedulerDigestState::from(right)
}

/// Decodes one required 16-byte UUID payload from the wire.
fn read_uuid(bytes: capnp::data::Reader<'_>) -> std::result::Result<Uuid, Error> {
    if bytes.len() != 16 {
        return Err(Error::failed("uuid must be 16 bytes".into()));
    }

    let mut arr = [0u8; 16];
    arr.copy_from_slice(bytes);
    Ok(Uuid::from_bytes(arr))
}

/// Returns the current Unix timestamp in milliseconds for digest freshness ordering.
fn current_unix_ms() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().min(u64::MAX as u128) as u64,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        SchedulerDigestEvent, SchedulerDigestPublisher, SchedulerDigestRegistry,
        SchedulerDigestValue, should_replace_scheduler_digest_event,
    };
    use crate::gossip::Message;
    use crate::scheduler::{ResourceSlot, SchedulerSnapshot, SlotCapacity, SlotState};
    use crate::store::replicated::scheduler_digests::open_scheduler_digest_store;
    use mantissa_store::codec::StoreValueCodec;
    use std::sync::Arc;
    use tempfile::tempdir;
    use uuid::Uuid;

    /// Builds one deterministic digest row used by scheduler digest storage tests.
    fn sample_digest(node_id: Uuid, snapshot_version: u64) -> SchedulerDigestValue {
        SchedulerDigestValue {
            node_id,
            snapshot_version,
            updated_at_unix_ms: 42,
            free_slot_count: 2,
            free_cpu_millis: 1_000,
            free_memory_bytes: 2_048,
            largest_free_slot_cpu_millis: 500,
            largest_free_slot_memory_bytes: 1_024,
            gpu_capacity: vec![crate::gpu::GpuCapacity {
                platform: crate::workload::model::ExecutionPlatform::Oci,
                capabilities: Default::default(),
                count: 1,
            }],
            gpu_runtime_ready: true,
        }
    }

    /// Builds one deterministic scheduler snapshot for digest publisher tests.
    fn sample_snapshot(version: u64) -> SchedulerSnapshot {
        SchedulerSnapshot {
            version,
            slots: vec![ResourceSlot {
                slot_id: 1,
                capacity: SlotCapacity::new(1_000, 2_048),
                state: SlotState::Free,
            }],
            gpu_devices: Vec::new(),
        }
    }

    /// Newer snapshot versions should win when coalescing concurrent digest upserts.
    #[test]
    fn newer_snapshot_version_wins() {
        let node_id = Uuid::new_v4();
        let current = SchedulerDigestEvent::Upsert(Box::new(SchedulerDigestValue {
            node_id,
            snapshot_version: 4,
            updated_at_unix_ms: 10,
            free_slot_count: 2,
            free_cpu_millis: 2_000,
            free_memory_bytes: 4_096,
            largest_free_slot_cpu_millis: 1_000,
            largest_free_slot_memory_bytes: 2_048,
            gpu_capacity: Vec::new(),
            gpu_runtime_ready: false,
        }));
        let candidate = SchedulerDigestEvent::Upsert(Box::new(SchedulerDigestValue {
            node_id,
            snapshot_version: 5,
            updated_at_unix_ms: 1,
            free_slot_count: 1,
            free_cpu_millis: 1_000,
            free_memory_bytes: 2_048,
            largest_free_slot_cpu_millis: 1_000,
            largest_free_slot_memory_bytes: 2_048,
            gpu_capacity: Vec::new(),
            gpu_runtime_ready: false,
        }));

        assert!(should_replace_scheduler_digest_event(&current, &candidate));
    }

    /// Remove events should win over any queued digest upsert for the same node.
    #[test]
    fn remove_wins_over_upsert() {
        let node_id = Uuid::new_v4();
        let current = SchedulerDigestEvent::Upsert(Box::new(SchedulerDigestValue {
            node_id,
            snapshot_version: 4,
            updated_at_unix_ms: 10,
            free_slot_count: 2,
            free_cpu_millis: 2_000,
            free_memory_bytes: 4_096,
            largest_free_slot_cpu_millis: 1_000,
            largest_free_slot_memory_bytes: 2_048,
            gpu_capacity: Vec::new(),
            gpu_runtime_ready: false,
        }));
        let candidate = SchedulerDigestEvent::Remove(node_id);

        assert!(should_replace_scheduler_digest_event(&current, &candidate));
    }

    /// Timestamp-only digest events should not replace a queued semantic update.
    #[test]
    fn timestamp_only_digest_event_does_not_replace_upsert() {
        let node_id = Uuid::new_v4();
        let current_digest = sample_digest(node_id, 4);
        let mut timestamp_only = current_digest.clone();
        timestamp_only.updated_at_unix_ms = timestamp_only.updated_at_unix_ms.saturating_add(1);
        let current = SchedulerDigestEvent::Upsert(Box::new(current_digest));
        let candidate = SchedulerDigestEvent::Upsert(Box::new(timestamp_only));

        assert!(!should_replace_scheduler_digest_event(&current, &candidate));
    }

    /// Local digest freshness should track when this node ingested the row, not the peer timestamp.
    #[tokio::test]
    async fn observed_digest_tracks_local_ingest_time() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("scheduler-digest-{}.redb", Uuid::new_v4()));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let store = open_scheduler_digest_store(db, actor).expect("open digest store");
        store
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild digest store");
        let registry = SchedulerDigestRegistry::new(store);
        let node_id = Uuid::new_v4();

        registry
            .upsert(SchedulerDigestValue {
                node_id,
                snapshot_version: 9,
                updated_at_unix_ms: 1,
                free_slot_count: 2,
                free_cpu_millis: 1_000,
                free_memory_bytes: 2_048,
                largest_free_slot_cpu_millis: 500,
                largest_free_slot_memory_bytes: 1_024,
                gpu_capacity: Vec::new(),
                gpu_runtime_ready: true,
            })
            .await
            .expect("upsert digest");

        let observed = registry
            .get_observed(node_id)
            .expect("lookup observed digest")
            .expect("observed digest");
        assert_eq!(observed.digest.node_id, node_id);
        assert!(
            observed.observed_at_unix_ms > observed.digest.updated_at_unix_ms,
            "local ingest time should not reuse the peer-provided digest timestamp"
        );
    }

    /// Repeated or older digest observations should not create extra MVReg roots.
    #[tokio::test]
    async fn stale_or_duplicate_digest_observation_does_not_move_root() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("scheduler-digest-noop-{}.redb", Uuid::new_v4()));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let store = open_scheduler_digest_store(db, actor).expect("open digest store");
        store
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild digest store");
        let registry = SchedulerDigestRegistry::new(store);
        let node_id = Uuid::new_v4();
        let current = sample_digest(node_id, 12);
        let stale = sample_digest(node_id, 11);

        registry
            .upsert(current.clone())
            .await
            .expect("upsert current digest");
        let root_after_current = registry.store.root_digest().await.unwrap();
        let clock_after_current = registry.store.change_clock();

        registry
            .upsert(current.clone())
            .await
            .expect("repeat current digest");
        assert_eq!(
            registry.store.root_digest().await.unwrap(),
            root_after_current
        );
        assert_eq!(registry.store.change_clock(), clock_after_current);

        registry.upsert(stale).await.expect("observe stale digest");
        assert_eq!(
            registry.store.root_digest().await.unwrap(),
            root_after_current
        );
        assert_eq!(registry.store.change_clock(), clock_after_current);
        assert_eq!(
            registry.get(node_id).expect("lookup digest"),
            Some(current),
            "stale observation should not replace the canonical digest"
        );
    }

    /// Timestamp-only digest observations should not create extra MVReg roots.
    #[tokio::test]
    async fn timestamp_only_digest_observation_does_not_move_root() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join(format!(
            "scheduler-digest-timestamp-{}.redb",
            Uuid::new_v4()
        ));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let store = open_scheduler_digest_store(db, actor).expect("open digest store");
        store
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild digest store");
        let registry = SchedulerDigestRegistry::new(store);
        let node_id = Uuid::new_v4();
        let current = sample_digest(node_id, 12);
        let mut timestamp_only = current.clone();
        timestamp_only.updated_at_unix_ms =
            timestamp_only.updated_at_unix_ms.saturating_add(30_000);

        registry
            .upsert(current.clone())
            .await
            .expect("upsert current digest");
        let root_after_current = registry.store.root_digest().await.unwrap();
        let clock_after_current = registry.store.change_clock();

        registry
            .upsert(timestamp_only)
            .await
            .expect("observe timestamp-only digest");

        assert_eq!(
            registry.store.root_digest().await.unwrap(),
            root_after_current
        );
        assert_eq!(registry.store.change_clock(), clock_after_current);
        assert_eq!(
            registry.get(node_id).expect("lookup digest"),
            Some(current),
            "timestamp-only observation should not replace the canonical digest"
        );
    }

    /// Republishing the same snapshot should not gossip a timestamp-only digest refresh.
    #[tokio::test]
    async fn timestamp_only_digest_publish_does_not_gossip() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("scheduler-digest-publish-{}.redb", Uuid::new_v4()));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let store = open_scheduler_digest_store(db, actor).expect("open digest store");
        store
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild digest store");
        let registry = SchedulerDigestRegistry::new(store);
        let node_id = Uuid::new_v4();
        let (gossip_tx, gossip_rx) = async_channel::bounded(2);
        let publisher = SchedulerDigestPublisher::new(registry, gossip_tx, node_id);
        let snapshot = sample_snapshot(7);

        publisher
            .publish_from_snapshot(&snapshot)
            .await
            .expect("publish initial digest");
        let first = gossip_rx.recv().await.expect("receive initial digest");
        match first {
            Message::SchedulerDigest {
                event: SchedulerDigestEvent::Upsert(digest),
                ..
            } => {
                assert_eq!(digest.node_id, node_id);
                assert_eq!(digest.snapshot_version, snapshot.version);
            }
            _ => panic!("initial snapshot publish should gossip digest upsert"),
        }

        publisher
            .publish_from_snapshot(&snapshot)
            .await
            .expect("publish timestamp-only digest");
        let extra =
            tokio::time::timeout(std::time::Duration::from_millis(20), gossip_rx.recv()).await;
        assert!(
            extra.is_err(),
            "timestamp-only snapshot publish should not gossip another digest"
        );
    }

    /// Scheduler digest values should round-trip through the Cap'n Proto store-value codec.
    #[test]
    fn store_value_codec_roundtrips_scheduler_digest() {
        let digest = sample_digest(Uuid::new_v4(), 11);

        let encoded = digest
            .encode_store_value()
            .expect("encode scheduler digest store value");
        let decoded = SchedulerDigestValue::decode_store_value(&encoded)
            .expect("decode scheduler digest store value");

        assert_eq!(decoded, digest);
    }

    /// Reopening the scheduler digest store should decode Cap'n Proto MVReg rows from Redb.
    #[tokio::test]
    async fn scheduler_digest_store_reopens_capnp_rows() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("scheduler-digest-reopen-{}.redb", Uuid::new_v4()));
        let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let digest = sample_digest(node_id, 12);

        {
            let store = open_scheduler_digest_store(db.clone(), actor).expect("open digest store");
            let registry = SchedulerDigestRegistry::new(store);
            registry
                .upsert(digest.clone())
                .await
                .expect("upsert digest");
        }

        let reopened = open_scheduler_digest_store(db, actor).expect("reopen digest store");
        reopened
            .rebuild_mst_from_disk()
            .await
            .expect("rebuild digest MST");
        let registry = SchedulerDigestRegistry::new(reopened);
        let got = registry
            .get(node_id)
            .expect("lookup reopened digest")
            .expect("digest present");

        assert_eq!(got, digest);
    }
}
