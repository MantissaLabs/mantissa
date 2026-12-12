use crate::cluster::{ClusterId, ClusterViewId};
use crate::store::replicated::open::open_arc_store;
use crate::store::tx::{into_io, with_read_tx, with_write_tx};
use mantissa_protocol::topology::{
    cluster_name_record, cluster_node_count_record, cluster_view_id, cluster_view_metadata_record,
};
use mantissa_store::adapter::StoreMvRegAdapterSorted;
use mantissa_store::codec::StoreValueCodec;
use mantissa_store::database::{Database, WriteTransaction};
use mantissa_store::hash::XXHash128;
use mantissa_store::mst_store::CrdtMstStore;
use mantissa_store::mvreg::MvRegSnapshot;
use mantissa_store::table_set::TableSet;
use mantissa_store::uuid_key::UuidKey;
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io;
use std::io::Cursor;
use std::sync::Arc;
use uuid::Uuid;

/// Redb table storing one persisted active cluster view record.
const T_ACTIVE_CLUSTER_VIEW: TableDefinition<&'static str, &'static [u8]> =
    TableDefinition::new("active_cluster_view");

/// Redb table storing the operation that installed the current active cluster view.
const T_ACTIVE_CLUSTER_TRANSITION: TableDefinition<&'static str, &'static [u8]> =
    TableDefinition::new("active_cluster_transition");

/// Redb table storing nodes assigned outside the locally active cluster view.
const T_OUT_OF_VIEW_NODES: TableDefinition<&'static str, &'static [u8]> =
    TableDefinition::new("out_of_view_nodes");

/// Redb table storing source views whose replicated retirement still needs publication.
const T_PENDING_VIEW_RETIREMENTS: TableDefinition<&'static [u8], &'static [u8]> =
    TableDefinition::new("pending_cluster_view_retirements");

/// Stable key used for the single active-view row.
const ACTIVE_VIEW_KEY: &str = "active";

/// Local record of the split that paused writes before pruning the parent view.
const PAUSED_WRITES_KEY: &str = "paused_writes";

/// Cluster-view domain tables replicated through anti-entropy.
pub struct ClusterViewDomainTables;

impl TableSet for ClusterViewDomainTables {
    const VALUES: &'static str = "cluster_view_values";
    const TOMBS: &'static str = "cluster_view_tombs";
    const TOMBS_BY_OBSERVED: &'static str = "cluster_view_tombs_by_observed";
    const META: &'static str = "cluster_view_meta";
}

/// Specialized MST/CRDT store for replicated cluster-view lineage metadata.
pub type ClusterViewDomainStoreInner = CrdtMstStore<
    StoreMvRegAdapterSorted<UuidKey, ClusterViewMetadataRecord, Uuid>,
    XXHash128,
    ClusterViewDomainTables,
>;

/// Shared handle to the cluster-view metadata domain store.
pub type ClusterViewDomainStore = Arc<ClusterViewDomainStoreInner>;

/// Local cluster-view boundary restored before network traffic is accepted.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PersistedClusterView {
    pub active_view: Option<ClusterViewId>,
    pub out_of_view_node_ids: HashSet<Uuid>,
}

/// Conflict-resolved cluster lineage name record.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ClusterNameRecord {
    pub name: String,
    pub updated_at_unix_ms: u64,
    pub actor_node_id: Uuid,
}

impl ClusterNameRecord {
    /// Returns whether this record should replace `current` in deterministic conflict resolution.
    ///
    /// This keeps cluster-name convergence stable across peers by ordering writes by:
    /// `updated_at_unix_ms`, then `actor_node_id`, then the name text.
    fn supersedes(&self, current: &Self) -> bool {
        self.precedence_key() > current.precedence_key()
    }

    /// Builds the ordering key used for deterministic cluster-name conflict resolution.
    fn precedence_key(&self) -> (u64, Uuid, &str) {
        (
            self.updated_at_unix_ms,
            self.actor_node_id,
            self.name.as_str(),
        )
    }

    /// Returns the timestamp a local rename should use after observing the current winner.
    ///
    /// Local renames are causally newer than the row they replace, even when the wall clock has
    /// not advanced to the next millisecond. Moving the timestamp forward keeps actor-id ordering
    /// from rejecting an otherwise valid user rename.
    fn next_publish_timestamp_after(current: Option<&Self>, now_unix_ms: u64) -> u64 {
        let Some(current) = current else {
            return now_unix_ms;
        };
        now_unix_ms.max(current.updated_at_unix_ms.saturating_add(1))
    }
}

/// Conflict-resolved cluster lineage node-count record.
#[derive(Clone, Debug, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ClusterNodeCountRecord {
    pub node_count: u32,
    pub source_view: ClusterViewId,
    pub updated_at_unix_ms: u64,
    pub actor_node_id: Uuid,
    pub membership_generation: u64,
}

impl ClusterNodeCountRecord {
    /// Returns whether this record was computed by the cluster lineage it summarizes.
    fn authoritative_for(&self, cluster_id: ClusterId) -> bool {
        self.source_view.cluster_id == cluster_id
    }

    /// Returns whether this record should replace `current` for the target lineage.
    fn supersedes_for(&self, cluster_id: ClusterId, current: &Self) -> bool {
        self.precedence_key(cluster_id) > current.precedence_key(cluster_id)
    }

    /// Builds the ordering key used for deterministic node-count conflict resolution.
    ///
    /// The authority bit prevents metadata from another split view from replacing the count
    /// computed by the lineage being summarized. Publishers that replace an observed row for the
    /// same view must write a strictly newer timestamp. Membership generation resolves
    /// same-millisecond membership changes before actor id, so a survivor's leave-derived count
    /// can beat a stale split-time count from the peer that left.
    fn precedence_key(&self, cluster_id: ClusterId) -> (bool, u64, u64, u64, Uuid, u32) {
        (
            self.authoritative_for(cluster_id),
            self.source_view.epoch,
            self.updated_at_unix_ms,
            self.membership_generation,
            self.actor_node_id,
            self.node_count,
        )
    }

    /// Returns the timestamp a local publisher should use for its next visible count row.
    ///
    /// Node-count updates are often written immediately after a split or leave, so two different
    /// actors can publish different counts in the same millisecond. If this publisher already
    /// observed a winning row for the exact same view, the replacement is causally after that row
    /// and must sort after it before actor-id tie breaking can hide the fresh membership count.
    pub(crate) fn next_publish_timestamp_after(
        current: Option<&Self>,
        local_view: ClusterViewId,
        now_unix_ms: u64,
    ) -> u64 {
        let Some(current) = current.filter(|record| record.source_view == local_view) else {
            return now_unix_ms;
        };
        now_unix_ms.max(current.updated_at_unix_ms.saturating_add(1))
    }
}

/// Replicated cluster lineage metadata carried through the `cluster_views` sync domain.
///
/// Each field uses its own last-writer metadata so future cluster-level metadata can be added
/// without introducing one monolithic precedence order for unrelated fields.
#[derive(Clone, Debug, Default, Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ClusterViewMetadataRecord {
    #[serde(default)]
    pub name: Option<ClusterNameRecord>,
    #[serde(default)]
    pub node_count: Option<ClusterNodeCountRecord>,
    #[serde(default)]
    pub retired_through_epoch: Option<u64>,
}

impl ClusterViewMetadataRecord {
    /// Returns true when this metadata row carries no fields.
    fn is_empty(&self) -> bool {
        self.name.is_none() && self.node_count.is_none() && self.retired_through_epoch.is_none()
    }

    /// Merges two metadata rows by resolving each field independently.
    fn merge_for(cluster_id: ClusterId, left: &Self, right: &Self) -> Self {
        let name = match (&left.name, &right.name) {
            (Some(left), Some(right)) => {
                if right.supersedes(left) {
                    Some(right.clone())
                } else {
                    Some(left.clone())
                }
            }
            (Some(left), None) => Some(left.clone()),
            (None, Some(right)) => Some(right.clone()),
            (None, None) => None,
        };
        let node_count = match (&left.node_count, &right.node_count) {
            (Some(left), Some(right)) => {
                if right.supersedes_for(cluster_id, left) {
                    Some(right.clone())
                } else {
                    Some(left.clone())
                }
            }
            (Some(left), None) => Some(left.clone()),
            (None, Some(right)) => Some(right.clone()),
            (None, None) => None,
        };
        let retired_through_epoch = match (left.retired_through_epoch, right.retired_through_epoch)
        {
            (Some(left), Some(right)) => Some(left.max(right)),
            (Some(epoch), None) | (None, Some(epoch)) => Some(epoch),
            (None, None) => None,
        };
        Self {
            name,
            node_count,
            retired_through_epoch,
        }
    }

    /// Builds one merged metadata winner from a raw MVReg snapshot.
    ///
    /// Non-authoritative node-count rows can still be present after raw sync, but they are hidden
    /// from the resolved view instead of being allowed to seed an incorrect cluster size.
    fn winner_for(cluster_id: ClusterId, snapshot: &MvRegSnapshot<Self>) -> Option<Self> {
        let mut merged = None::<Self>;
        for value in snapshot.as_slice() {
            merged = Some(match merged {
                Some(current) => Self::merge_for(cluster_id, &current, value),
                None => value.clone(),
            });
        }
        merged
            .map(|mut record| {
                if record
                    .node_count
                    .as_ref()
                    .is_some_and(|count| !count.authoritative_for(cluster_id))
                {
                    record.node_count = None;
                }
                record
            })
            .filter(|record| !record.is_empty())
    }
}

impl StoreValueCodec for ClusterViewMetadataRecord {
    /// Encodes one cluster-view metadata record as the stable Cap'n Proto store value.
    fn encode_store_value(&self) -> mantissa_store::Result<Vec<u8>> {
        let mut message = capnp::message::Builder::new_default();
        write_cluster_view_metadata_record(
            message.init_root::<cluster_view_metadata_record::Builder<'_>>(),
            self,
        );
        Ok(capnp::serialize::write_message_to_words(&message))
    }

    /// Decodes one cluster-view metadata record from the stable Cap'n Proto store value.
    fn decode_store_value(bytes: &[u8]) -> mantissa_store::Result<Self> {
        let mut cursor = Cursor::new(bytes);
        let reader =
            capnp::serialize::read_message(&mut cursor, capnp::message::ReaderOptions::new())
                .map_err(cluster_view_store_codec_error)?;
        let record = reader
            .get_root::<cluster_view_metadata_record::Reader<'_>>()
            .map_err(cluster_view_store_codec_error)?;
        read_cluster_view_metadata_record(record).map_err(cluster_view_store_codec_error)
    }
}

/// Encodes one cluster-view metadata row into the store schema.
fn write_cluster_view_metadata_record(
    mut builder: cluster_view_metadata_record::Builder<'_>,
    record: &ClusterViewMetadataRecord,
) {
    if let Some(name) = record.name.as_ref() {
        write_cluster_name_record(builder.reborrow().init_name(), name);
    }
    if let Some(node_count) = record.node_count.as_ref() {
        write_cluster_node_count_record(builder.reborrow().init_node_count(), node_count);
    }
    if let Some(retired_through_epoch) = record.retired_through_epoch {
        builder
            .reborrow()
            .init_retirement()
            .set_through_epoch(retired_through_epoch);
    }
}

/// Decodes one cluster-view metadata row from the store schema.
fn read_cluster_view_metadata_record(
    reader: cluster_view_metadata_record::Reader<'_>,
) -> Result<ClusterViewMetadataRecord, capnp::Error> {
    let name = if reader.has_name() {
        Some(read_cluster_name_record(reader.get_name()?)?)
    } else {
        None
    };
    let node_count = if reader.has_node_count() {
        Some(read_cluster_node_count_record(reader.get_node_count()?)?)
    } else {
        None
    };
    let retired_through_epoch = if reader.has_retirement() {
        Some(reader.get_retirement()?.get_through_epoch())
    } else {
        None
    };
    Ok(ClusterViewMetadataRecord {
        name,
        node_count,
        retired_through_epoch,
    })
}

/// Encodes one cluster name record into the store schema.
fn write_cluster_name_record(
    mut builder: cluster_name_record::Builder<'_>,
    record: &ClusterNameRecord,
) {
    builder.set_name(&record.name);
    builder.set_updated_at_unix_ms(record.updated_at_unix_ms);
    builder.set_actor_node_id(record.actor_node_id.as_bytes());
}

/// Decodes one cluster name record from the store schema.
fn read_cluster_name_record(
    reader: cluster_name_record::Reader<'_>,
) -> Result<ClusterNameRecord, capnp::Error> {
    Ok(ClusterNameRecord {
        name: reader.get_name()?.to_str()?.to_string(),
        updated_at_unix_ms: reader.get_updated_at_unix_ms(),
        actor_node_id: read_uuid_data(reader.get_actor_node_id()?, "cluster name actor node id")?,
    })
}

/// Encodes one cluster node-count record into the store schema.
fn write_cluster_node_count_record(
    mut builder: cluster_node_count_record::Builder<'_>,
    record: &ClusterNodeCountRecord,
) {
    builder.set_node_count(record.node_count);
    builder.set_updated_at_unix_ms(record.updated_at_unix_ms);
    builder.set_actor_node_id(record.actor_node_id.as_bytes());
    record
        .source_view
        .write_capnp(builder.reborrow().init_source_view());
    builder.set_membership_generation(record.membership_generation);
}

/// Decodes one cluster node-count record from the store schema.
fn read_cluster_node_count_record(
    reader: cluster_node_count_record::Reader<'_>,
) -> Result<ClusterNodeCountRecord, capnp::Error> {
    Ok(ClusterNodeCountRecord {
        node_count: reader.get_node_count(),
        source_view: ClusterViewId::from_capnp(reader.get_source_view()?)
            .map_err(capnp::Error::failed)?,
        updated_at_unix_ms: reader.get_updated_at_unix_ms(),
        actor_node_id: read_uuid_data(
            reader.get_actor_node_id()?,
            "cluster node-count actor node id",
        )?,
        membership_generation: reader.get_membership_generation(),
    })
}

/// Encodes one active cluster view into its local singleton store row.
fn encode_active_cluster_view(view: ClusterViewId) -> io::Result<Vec<u8>> {
    let mut message = capnp::message::Builder::new_default();
    view.write_capnp(message.init_root::<cluster_view_id::Builder<'_>>());
    Ok(capnp::serialize::write_message_to_words(&message))
}

/// Decodes one active cluster view from its local singleton store row.
fn decode_active_cluster_view(bytes: &[u8]) -> io::Result<ClusterViewId> {
    let mut cursor = Cursor::new(bytes);
    let reader = capnp::serialize::read_message(&mut cursor, capnp::message::ReaderOptions::new())
        .map_err(into_io)?;
    let view = reader
        .get_root::<cluster_view_id::Reader<'_>>()
        .map_err(into_io)?;
    ClusterViewId::from_capnp(view).map_err(io::Error::other)
}

/// Reads the saved view from the caller's transaction so checks and mutations share a snapshot.
fn read_active_view(
    table: &impl ReadableTable<&'static str, &'static [u8]>,
) -> io::Result<Option<ClusterViewId>> {
    table
        .get(ACTIVE_VIEW_KEY)
        .map_err(into_io)?
        .map(|payload| decode_active_cluster_view(payload.value()))
        .transpose()
}

/// Encodes out-of-view node UUIDs in stable byte order for the local singleton row.
fn encode_out_of_view_node_ids(node_ids: &HashSet<Uuid>) -> Vec<u8> {
    let mut node_ids = node_ids.iter().copied().collect::<Vec<_>>();
    node_ids.sort_unstable();
    let mut encoded = Vec::with_capacity(node_ids.len().saturating_mul(16));
    for node_id in node_ids {
        encoded.extend_from_slice(node_id.as_bytes());
    }
    encoded
}

/// Decodes the sibling-view node set and rejects truncated or duplicate UUIDs.
fn decode_out_of_view_node_ids(bytes: &[u8]) -> io::Result<HashSet<Uuid>> {
    let (node_ids, remainder) = bytes.as_chunks::<16>();
    let mut peer_ids = HashSet::with_capacity(node_ids.len());
    for &node_bytes in node_ids {
        let node_id = Uuid::from_bytes(node_bytes);
        if !peer_ids.insert(node_id) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("duplicate out-of-view node {node_id}"),
            ));
        }
    }

    if !remainder.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "out-of-view node data is not a sequence of UUIDs",
        ));
    }

    Ok(peer_ids)
}

/// Decodes one required UUID from a store `Data` field.
fn read_uuid_data(data: capnp::data::Reader<'_>, field: &str) -> Result<Uuid, capnp::Error> {
    let bytes = data.to_owned();
    let slice: [u8; 16] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| capnp::Error::failed(format!("invalid {field}: expected 16-byte UUID")))?;
    Ok(Uuid::from_bytes(slice))
}

/// Converts cluster-view store-codec errors into the CRDT store error type.
fn cluster_view_store_codec_error<E: std::fmt::Display>(
    error: E,
) -> Box<mantissa_store::error::Error> {
    Box::new(mantissa_store::error::Error::Other(format!(
        "cluster-view store codec error: {error}"
    )))
}

/// Durable store for local active-view state and replicated cluster-view lineage metadata.
#[derive(Clone)]
pub struct ClusterViewStore {
    db: Arc<Database>,
    cluster_view_domain: ClusterViewDomainStore,
}

impl ClusterViewStore {
    /// Opens local and replicated cluster-view storage with one actor id for CRDT writes.
    pub fn new(db: Arc<Database>, actor_node_id: Uuid) -> io::Result<Self> {
        with_write_tx(&db, |tx| {
            let _ = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            let _ = tx
                .open_table(T_ACTIVE_CLUSTER_TRANSITION)
                .map_err(into_io)?;
            let _ = tx.open_table(T_OUT_OF_VIEW_NODES).map_err(into_io)?;
            let _ = tx.open_table(T_PENDING_VIEW_RETIREMENTS).map_err(into_io)?;
            Ok(())
        })?;

        let cluster_view_domain = open_arc_store(db.clone(), actor_node_id, |db, actor| {
            ClusterViewDomainStoreInner::builder(db, actor)
                .with_preserve_local_tombs(true)
                .build()
        })?;

        Ok(Self {
            db,
            cluster_view_domain,
        })
    }

    /// Rebuilds the cluster-view MST without deleting metadata if stored rows cannot be read.
    pub async fn rebuild_cluster_view_domain_mst(&self) -> io::Result<()> {
        self.cluster_view_domain
            .rebuild_mst_from_disk()
            .await
            .map_err(io::Error::other)
    }

    /// Returns the replicated cluster-view root under one negotiated schema projection.
    pub async fn root_digest_at_version(
        &self,
        root_schema_version: u32,
    ) -> mantissa_store::Result<[u8; 16]> {
        self.cluster_view_domain
            .root_digest_at_version(root_schema_version)
            .await
    }

    /// Returns the replicated cluster-view metadata domain handle for sync anti-entropy.
    pub fn cluster_view_domain_store(&self) -> ClusterViewDomainStore {
        self.cluster_view_domain.clone()
    }

    /// Loads the active view and its node boundary from one Redb snapshot.
    pub fn read_persisted_cluster_view(&self) -> io::Result<PersistedClusterView> {
        with_read_tx(&self.db, |tx| {
            let active_views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            let active_view = read_active_view(&active_views)?;
            let out_of_view_nodes = tx.open_table(T_OUT_OF_VIEW_NODES).map_err(into_io)?;
            let out_of_view_node_ids =
                match out_of_view_nodes.get(ACTIVE_VIEW_KEY).map_err(into_io)? {
                    Some(payload) => decode_out_of_view_node_ids(payload.value())?,
                    None => HashSet::new(),
                };
            Ok(PersistedClusterView {
                active_view,
                out_of_view_node_ids,
            })
        })
    }

    /// Refuse to start a guest if the view that prepared its disk can no
    /// longer publish the launch. The write still checks again at commit.
    pub(crate) fn check_launch_view(db: &Database, expected: ClusterViewId) -> io::Result<()> {
        with_read_tx(db, |tx| {
            let views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            Self::check_write_view(&views, expected)
        })
    }

    /// Accepts a view-scoped mutation only while this transaction can still write for that view.
    pub(crate) fn require_write_view(
        tx: &WriteTransaction<'_>,
        expected: ClusterViewId,
    ) -> io::Result<()> {
        let views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
        Self::check_write_view(&views, expected)
    }

    /// Use the same durable view and split pause for preflight and commit.
    fn check_write_view(
        views: &impl ReadableTable<&'static str, &'static [u8]>,
        expected: ClusterViewId,
    ) -> io::Result<()> {
        if views.get(PAUSED_WRITES_KEY).map_err(into_io)?.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("writes for cluster view {expected} are paused during a split"),
            ));
        }

        let active = read_active_view(views)?.unwrap_or_else(ClusterViewId::legacy_default);
        if active != expected {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                format!("local cluster view changed from {expected} to {active}"),
            ));
        }

        Ok(())
    }

    /// Stops parent-view writes before split participants prune rows that must stay absent.
    pub(crate) fn pause_split_view_writes(
        &self,
        parent: ClusterViewId,
        operation: Uuid,
    ) -> io::Result<()> {
        with_write_tx(&self.db, |tx| {
            let mut views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            let active = read_active_view(&views)?.unwrap_or_else(ClusterViewId::legacy_default);
            if active != parent {
                return Err(io::Error::other(format!(
                    "cannot pause split writes for {parent} while {active} is active"
                )));
            }

            if let Some(paused) = views.get(PAUSED_WRITES_KEY).map_err(into_io)? {
                if paused.value() == operation.as_bytes() {
                    return Ok(());
                }
                return Err(io::Error::other(
                    "a different split already paused view writes",
                ));
            }

            views
                .insert(PAUSED_WRITES_KEY, operation.as_bytes().as_slice())
                .map_err(into_io)?;
            Ok(())
        })
    }

    /// Identifies the split whose local pruning still needs to finish or be cancelled.
    pub(crate) fn split_with_paused_view_writes(&self) -> io::Result<Option<Uuid>> {
        with_read_tx(&self.db, |tx| {
            let views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            views
                .get(PAUSED_WRITES_KEY)
                .map_err(into_io)?
                .map(|paused| Uuid::from_slice(paused.value()).map_err(into_io))
                .transpose()
        })
    }

    /// Lets sync restore the parent from its peers if the split was aborted after local pruning.
    pub(crate) fn resume_aborted_split_view_writes(&self, operation: Uuid) -> io::Result<()> {
        with_write_tx(&self.db, |tx| {
            let mut views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            let paused_by_operation = views
                .get(PAUSED_WRITES_KEY)
                .map_err(into_io)?
                .is_some_and(|paused| paused.value() == operation.as_bytes());
            if paused_by_operation {
                views.remove(PAUSED_WRITES_KEY).map_err(into_io)?;
            }

            Ok(())
        })
    }

    /// Persists an active view that was not installed by a cluster transition.
    ///
    /// Clearing the operation marker prevents an earlier split from claiming an unrelated view
    /// installation during crash recovery.
    pub fn write_active_view(&self, view: ClusterViewId) -> io::Result<()> {
        self.write_active_view_state(view, &[], None, &HashSet::new())
    }

    /// Persists a transition's view, out-of-view nodes, identity, and retirements atomically.
    ///
    /// The operation identity proves which split installed the target view. Pending retirement
    /// rows close the separate crash window before replicated retirement publication completes.
    pub fn install_cluster_transition(
        &self,
        operation_id: Uuid,
        view: ClusterViewId,
        retired_views: &[ClusterViewId],
        out_of_view_node_ids: &HashSet<Uuid>,
    ) -> io::Result<()> {
        self.write_active_view_state(
            view,
            retired_views,
            Some(operation_id),
            out_of_view_node_ids,
        )
    }

    /// Returns whether one operation atomically installed the current active view.
    pub fn active_view_was_installed_by(
        &self,
        operation_id: Uuid,
        view: ClusterViewId,
    ) -> io::Result<bool> {
        with_read_tx(&self.db, |tx| {
            let active_views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;
            let Some(active_view) = active_views.get(ACTIVE_VIEW_KEY).map_err(into_io)? else {
                return Ok(false);
            };
            if decode_active_cluster_view(active_view.value())? != view {
                return Ok(false);
            }

            let transitions = tx
                .open_table(T_ACTIVE_CLUSTER_TRANSITION)
                .map_err(into_io)?;
            let Some(installed_by) = transitions.get(ACTIVE_VIEW_KEY).map_err(into_io)? else {
                return Ok(false);
            };
            let installed_by = Uuid::from_slice(installed_by.value()).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid active cluster transition id: {error}"),
                )
            })?;
            Ok(installed_by == operation_id)
        })
    }

    /// Writes local active-view recovery state in one Redb transaction.
    fn write_active_view_state(
        &self,
        view: ClusterViewId,
        retired_views: &[ClusterViewId],
        operation_id: Option<Uuid>,
        out_of_view_node_ids: &HashSet<Uuid>,
    ) -> io::Result<()> {
        let payload = encode_active_cluster_view(view)?;
        let operation_payload = operation_id.map(|id| id.as_bytes().to_vec());
        let out_of_view_nodes_payload = encode_out_of_view_node_ids(out_of_view_node_ids);
        let mut retirement_payloads = retired_views
            .iter()
            .copied()
            .filter(|retired_view| *retired_view != view)
            .map(encode_active_cluster_view)
            .collect::<io::Result<Vec<_>>>()?;
        retirement_payloads.sort();
        retirement_payloads.dedup();

        with_write_tx(&self.db, |tx| {
            {
                let mut views = tx.open_table(T_ACTIVE_CLUSTER_VIEW).map_err(into_io)?;

                // Only the split that pruned this node's rows can install a view and unpause it.
                let paused_by_another_split = views
                    .get(PAUSED_WRITES_KEY)
                    .map_err(into_io)?
                    .is_some_and(|paused| operation_payload.as_deref() != Some(paused.value()));
                if paused_by_another_split {
                    return Err(io::Error::other(
                        "a different split already paused view writes",
                    ));
                }

                views
                    .insert(ACTIVE_VIEW_KEY, payload.as_slice())
                    .map_err(into_io)?;
                views.remove(PAUSED_WRITES_KEY).map_err(into_io)?;
            }
            {
                let mut transition = tx
                    .open_table(T_ACTIVE_CLUSTER_TRANSITION)
                    .map_err(into_io)?;
                if let Some(operation_payload) = operation_payload.as_ref() {
                    transition
                        .insert(ACTIVE_VIEW_KEY, operation_payload.as_slice())
                        .map_err(into_io)?;
                } else {
                    let _ = transition.remove(ACTIVE_VIEW_KEY).map_err(into_io)?;
                }
            }
            {
                let mut out_of_view = tx.open_table(T_OUT_OF_VIEW_NODES).map_err(into_io)?;
                out_of_view
                    .insert(ACTIVE_VIEW_KEY, out_of_view_nodes_payload.as_slice())
                    .map_err(into_io)?;
            }
            {
                let mut pending = tx.open_table(T_PENDING_VIEW_RETIREMENTS).map_err(into_io)?;
                for retirement in &retirement_payloads {
                    pending
                        .insert(retirement.as_slice(), retirement.as_slice())
                        .map_err(into_io)?;
                }
            }
            Ok(())
        })
    }

    /// Lists source views whose replicated retirement publication is still pending locally.
    pub fn pending_view_retirements(&self) -> io::Result<Vec<ClusterViewId>> {
        with_read_tx(&self.db, |tx| {
            let table = tx.open_table(T_PENDING_VIEW_RETIREMENTS).map_err(into_io)?;
            let mut views = table
                .iter()
                .map_err(into_io)?
                .map(|entry| {
                    let (_, value) = entry.map_err(into_io)?;
                    decode_active_cluster_view(value.value())
                })
                .collect::<io::Result<Vec<_>>>()?;
            views.sort();
            views.dedup();
            Ok(views)
        })
    }

    /// Clears one pending retirement after its replicated fact is durably visible locally.
    pub fn complete_view_retirement(&self, retired_view: ClusterViewId) -> io::Result<()> {
        let payload = encode_active_cluster_view(retired_view)?;
        with_write_tx(&self.db, |tx| {
            let mut pending = tx.open_table(T_PENDING_VIEW_RETIREMENTS).map_err(into_io)?;
            let _ = pending.remove(payload.as_slice()).map_err(into_io)?;
            Ok(())
        })
    }

    /// Reads the deterministic winning metadata currently visible for one cluster lineage.
    fn winning_cluster_metadata_for(
        &self,
        cluster_id: ClusterId,
    ) -> io::Result<Option<ClusterViewMetadataRecord>> {
        let key = UuidKey::from(cluster_id.to_uuid());
        let snapshot = self
            .cluster_view_domain
            .get_snapshot(&key)
            .map_err(io::Error::other)?;
        Ok(snapshot
            .as_ref()
            .and_then(|snapshot| ClusterViewMetadataRecord::winner_for(cluster_id, snapshot)))
    }

    /// Returns a timestamp that makes a local rename newer than the observed name winner.
    pub(crate) fn next_cluster_name_timestamp_for(
        &self,
        cluster_id: ClusterId,
        now_unix_ms: u64,
    ) -> io::Result<u64> {
        let current = self.winning_cluster_metadata_for(cluster_id)?;
        Ok(ClusterNameRecord::next_publish_timestamp_after(
            current.as_ref().and_then(|record| record.name.as_ref()),
            now_unix_ms,
        ))
    }

    /// Applies one conflict-resolved cluster name update and reports whether the row changed.
    pub async fn upsert_cluster_name(
        &self,
        cluster_id: ClusterId,
        incoming: &ClusterNameRecord,
    ) -> io::Result<bool> {
        let key = UuidKey::from(cluster_id.to_uuid());
        self.cluster_view_domain
            .update_value(&key, |snapshot| {
                let current = snapshot
                    .and_then(|snapshot| {
                        ClusterViewMetadataRecord::winner_for(cluster_id, snapshot)
                    })
                    .unwrap_or_default();
                if current
                    .name
                    .as_ref()
                    .is_some_and(|existing| !incoming.supersedes(existing))
                {
                    return None;
                }
                Some(ClusterViewMetadataRecord {
                    name: Some(incoming.clone()),
                    node_count: current.node_count,
                    retired_through_epoch: current.retired_through_epoch,
                })
            })
            .await
            .map_err(io::Error::other)
    }

    /// Applies one conflict-resolved cluster lineage node-count update and reports whether the row changed.
    pub async fn upsert_cluster_node_count(
        &self,
        cluster_id: ClusterId,
        incoming: &ClusterNodeCountRecord,
    ) -> io::Result<bool> {
        if !incoming.authoritative_for(cluster_id) {
            return Ok(false);
        }

        let key = UuidKey::from(cluster_id.to_uuid());
        self.cluster_view_domain
            .update_value(&key, |snapshot| {
                let current = snapshot
                    .and_then(|snapshot| {
                        ClusterViewMetadataRecord::winner_for(cluster_id, snapshot)
                    })
                    .unwrap_or_default();
                if current
                    .node_count
                    .as_ref()
                    .is_some_and(|existing| !incoming.supersedes_for(cluster_id, existing))
                {
                    return None;
                }
                Some(ClusterViewMetadataRecord {
                    name: current.name,
                    node_count: Some(incoming.clone()),
                    retired_through_epoch: current.retired_through_epoch,
                })
            })
            .await
            .map_err(io::Error::other)
    }

    /// Reads the deterministic winning node-count record currently visible for one cluster lineage.
    pub fn winning_cluster_node_count_for(
        &self,
        cluster_id: ClusterId,
    ) -> io::Result<Option<ClusterNodeCountRecord>> {
        Ok(self
            .winning_cluster_metadata_for(cluster_id)?
            .and_then(|record| record.node_count))
    }

    /// Publishes that this view and every earlier epoch in its lineage are retired.
    ///
    /// The maximum epoch is a monotonic topology fact, so transition replay becomes a no-op after
    /// the first publication while later epochs of the same lineage remain independently usable.
    pub async fn retire_view(&self, view: ClusterViewId) -> io::Result<bool> {
        let key = UuidKey::from(view.cluster_id.to_uuid());
        self.cluster_view_domain
            .update_value(&key, |snapshot| {
                let current = snapshot
                    .and_then(|snapshot| {
                        ClusterViewMetadataRecord::winner_for(view.cluster_id, snapshot)
                    })
                    .unwrap_or_default();
                if current
                    .retired_through_epoch
                    .is_some_and(|retired_epoch| retired_epoch >= view.epoch)
                {
                    return None;
                }
                Some(ClusterViewMetadataRecord {
                    name: current.name,
                    node_count: current.node_count,
                    retired_through_epoch: Some(view.epoch),
                })
            })
            .await
            .map_err(io::Error::other)
    }

    /// Returns whether topology has permanently retired the provided cluster view.
    pub fn view_is_retired(&self, view: ClusterViewId) -> io::Result<bool> {
        Ok(self
            .retired_through_epoch_for(view.cluster_id)?
            .is_some_and(|retired_epoch| retired_epoch >= view.epoch))
    }

    /// Returns the highest retired epoch visible for one cluster lineage.
    pub fn retired_through_epoch_for(&self, cluster_id: ClusterId) -> io::Result<Option<u64>> {
        Ok(self
            .winning_cluster_metadata_for(cluster_id)?
            .and_then(|record| record.retired_through_epoch))
    }

    /// Lists all persisted cluster lineage metadata rows as `(cluster_id, record)` tuples.
    pub fn list_cluster_metadata(&self) -> io::Result<Vec<(ClusterId, ClusterViewMetadataRecord)>> {
        let (actives, _tombs) = self
            .cluster_view_domain
            .load_all()
            .map_err(io::Error::other)?;
        let mut out = Vec::with_capacity(actives.len());

        for (cluster_key, snapshot) in actives {
            let cluster_id = ClusterId::from_uuid(cluster_key.to_uuid());
            let Some(record) = ClusterViewMetadataRecord::winner_for(cluster_id, &snapshot) else {
                continue;
            };
            out.push((cluster_id, record));
        }

        out.sort_by_key(|(view_id, _)| *view_id);
        Ok(out)
    }

    /// Lists all persisted cluster lineage names as `(cluster_id, record)` tuples.
    pub fn list_cluster_names(&self) -> io::Result<Vec<(ClusterId, ClusterNameRecord)>> {
        Ok(self
            .list_cluster_metadata()?
            .into_iter()
            .filter_map(|(cluster_id, record)| record.name.map(|name| (cluster_id, name)))
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mantissa_store::codec::StoreValueCodec;
    use mantissa_store::uuid_key::UuidKey;
    use tempfile::tempdir;

    /// Builds one authoritative node-count record for a test cluster lineage.
    fn count_record(
        view: ClusterViewId,
        node_count: u32,
        updated_at_unix_ms: u64,
        actor_node_id: Uuid,
        membership_generation: u64,
    ) -> ClusterNodeCountRecord {
        ClusterNodeCountRecord {
            node_count,
            source_view: view,
            updated_at_unix_ms,
            actor_node_id,
            membership_generation,
        }
    }

    /// Builds one metadata row that exercises every cluster-view store field.
    fn sample_metadata_record() -> ClusterViewMetadataRecord {
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let source_view = ClusterViewId::new(cluster_id, 7);
        ClusterViewMetadataRecord {
            name: Some(ClusterNameRecord {
                name: "production".to_string(),
                updated_at_unix_ms: 1_776_000_000_001,
                actor_node_id: Uuid::new_v4(),
            }),
            node_count: Some(count_record(
                source_view,
                7,
                1_776_000_000_002,
                Uuid::new_v4(),
                42,
            )),
            retired_through_epoch: Some(6),
        }
    }

    /// Cluster-view metadata should round-trip through the Cap'n Proto store-value codec.
    #[test]
    fn store_value_codec_roundtrips_cluster_view_metadata() {
        let record = sample_metadata_record();
        let encoded = record
            .encode_store_value()
            .expect("encode cluster-view metadata");
        let decoded = ClusterViewMetadataRecord::decode_store_value(&encoded)
            .expect("decode cluster-view metadata");
        assert_eq!(decoded, record);

        let name_only = ClusterViewMetadataRecord {
            node_count: None,
            ..record.clone()
        };
        let encoded = name_only
            .encode_store_value()
            .expect("encode name-only metadata");
        let decoded = ClusterViewMetadataRecord::decode_store_value(&encoded)
            .expect("decode name-only metadata");
        assert_eq!(decoded, name_only);

        let empty = ClusterViewMetadataRecord::default();
        let encoded = empty.encode_store_value().expect("encode empty metadata");
        let decoded =
            ClusterViewMetadataRecord::decode_store_value(&encoded).expect("decode empty metadata");
        assert_eq!(decoded, empty);
    }

    /// Independent metadata writes must preserve the highest visible retirement boundary.
    #[test]
    fn cluster_view_metadata_merge_preserves_retirement() {
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let name = ClusterNameRecord {
            name: "merged-lineage".to_string(),
            updated_at_unix_ms: 10,
            actor_node_id: Uuid::new_v4(),
        };
        let named = ClusterViewMetadataRecord {
            name: Some(name.clone()),
            ..ClusterViewMetadataRecord::default()
        };
        let retired = ClusterViewMetadataRecord {
            retired_through_epoch: Some(3),
            ..ClusterViewMetadataRecord::default()
        };

        let merged = ClusterViewMetadataRecord::merge_for(cluster_id, &named, &retired);
        assert_eq!(merged.name, Some(name));
        assert_eq!(merged.retired_through_epoch, Some(3));

        let advanced = ClusterViewMetadataRecord {
            retired_through_epoch: Some(5),
            ..ClusterViewMetadataRecord::default()
        };
        assert_eq!(
            ClusterViewMetadataRecord::merge_for(cluster_id, &merged, &advanced)
                .retired_through_epoch,
            Some(5)
        );
    }

    /// The local active-view singleton should use the existing Cap'n Proto view id schema.
    #[test]
    fn active_cluster_view_codec_roundtrips_view_ids() {
        let view = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), 42);
        let encoded = encode_active_cluster_view(view).expect("encode active cluster view");
        let decoded = decode_active_cluster_view(&encoded).expect("decode active cluster view");
        assert_eq!(decoded, view);
    }

    /// A restart must keep the parent protected until the same split finishes or aborts.
    #[test]
    fn split_write_pause_survives_database_reopen() {
        let directory = tempdir().expect("create cluster-view directory");
        let path = directory.path().join("state.redb");
        let actor = Uuid::new_v4();
        let parent = ClusterViewId::legacy_default();
        let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
        let split = Uuid::new_v4();

        {
            let db = Arc::new(Database::create(&path).expect("create state database"));
            let views = ClusterViewStore::new(db, actor).expect("open cluster-view store");
            views
                .pause_split_view_writes(parent, split)
                .expect("pause parent writes");
        }

        // Reopen the database and check that the parent is still blocked.
        let db = Arc::new(Database::open(path).expect("reopen state database"));
        let views = ClusterViewStore::new(db.clone(), actor).expect("restore cluster-view store");
        assert_eq!(
            views.split_with_paused_view_writes().expect("read pause"),
            Some(split)
        );
        assert!(with_write_tx(&db, |tx| ClusterViewStore::require_write_view(tx, parent)).is_err());

        // An unrelated operation cannot replace the view or cancel the pause.
        let other_split = Uuid::new_v4();
        assert!(
            views
                .install_cluster_transition(other_split, child, &[parent], &HashSet::new())
                .is_err()
        );
        views
            .resume_aborted_split_view_writes(other_split)
            .expect("ignore another operation");
        assert_eq!(
            views.split_with_paused_view_writes().expect("read pause"),
            Some(split)
        );

        // Aborting the split that owns the pause restores parent writes.
        views
            .resume_aborted_split_view_writes(split)
            .expect("resume the parent after abort");
        with_write_tx(&db, |tx| ClusterViewStore::require_write_view(tx, parent))
            .expect("allow parent writes after abort");

        // Completing that split clears the pause as part of installing the child.
        views
            .pause_split_view_writes(parent, split)
            .expect("pause parent writes again");
        views
            .install_cluster_transition(split, child, &[parent], &HashSet::new())
            .expect("install the child and clear the pause together");
        assert_eq!(
            views
                .split_with_paused_view_writes()
                .expect("read cleared pause"),
            None
        );
        with_write_tx(&db, |tx| ClusterViewStore::require_write_view(tx, child))
            .expect("allow child writes after installation");
    }

    /// Active-view installation must durably preserve unfinished view retirement work.
    #[test]
    fn active_view_installation_persists_pending_view_retirements() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cluster-view-retirements.redb");
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let operation_id = Uuid::new_v4();
        let source_a = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), 1);
        let source_b = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), 2);
        let target = source_b;
        let out_of_view_node_ids = HashSet::from([Uuid::new_v4(), Uuid::new_v4()]);

        {
            let store = ClusterViewStore::new(db.clone(), actor).expect("open cluster-view store");
            store
                .install_cluster_transition(
                    operation_id,
                    target,
                    &[source_a, source_b, source_a],
                    &out_of_view_node_ids,
                )
                .expect("install active view");
        }

        let store = ClusterViewStore::new(db, actor).expect("reopen cluster-view store");
        let persisted = store
            .read_persisted_cluster_view()
            .expect("read persisted cluster view");
        assert_eq!(persisted.active_view, Some(target));
        assert!(
            store
                .active_view_was_installed_by(operation_id, target)
                .expect("read active transition")
        );
        assert!(
            !store
                .active_view_was_installed_by(Uuid::new_v4(), target)
                .expect("reject another transition")
        );
        assert_eq!(persisted.out_of_view_node_ids, out_of_view_node_ids);
        assert_eq!(
            store
                .pending_view_retirements()
                .expect("read pending retirements"),
            vec![source_a],
            "the target view must never be recorded for retirement"
        );

        store
            .write_active_view(target)
            .expect("rewrite active view outside a transition");
        assert!(
            !store
                .active_view_was_installed_by(operation_id, target)
                .expect("read cleared transition")
        );
        assert!(
            store
                .read_persisted_cluster_view()
                .expect("read cleared cluster view")
                .out_of_view_node_ids
                .is_empty()
        );

        store
            .complete_view_retirement(source_a)
            .expect("complete retirement");
        assert!(
            store
                .pending_view_retirements()
                .expect("read completed retirements")
                .is_empty()
        );
    }

    /// View retirement must move forward monotonically without changing unrelated metadata.
    #[tokio::test]
    async fn cluster_view_retirement_is_monotonic() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cluster-view-retirement-metadata.redb");
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let store = ClusterViewStore::new(db, actor).expect("open cluster-view store");
        let name = ClusterNameRecord {
            name: "retired-lineage".to_string(),
            updated_at_unix_ms: 10,
            actor_node_id: actor,
        };
        store
            .upsert_cluster_name(cluster_id, &name)
            .await
            .expect("publish cluster name");

        let retired = ClusterViewId::new(cluster_id, 3);
        assert!(store.retire_view(retired).await.expect("retire view"));
        let first_root = store.cluster_view_domain.root_digest().await.unwrap();
        assert!(store.view_is_retired(retired).expect("read retirement"));
        assert!(
            store
                .view_is_retired(ClusterViewId::new(cluster_id, 2))
                .expect("read earlier retirement")
        );
        assert!(
            !store
                .view_is_retired(ClusterViewId::new(cluster_id, 4))
                .expect("read later view")
        );

        assert!(
            !store
                .retire_view(ClusterViewId::new(cluster_id, 2))
                .await
                .expect("replay older retirement")
        );
        assert_eq!(
            store.cluster_view_domain.root_digest().await.unwrap(),
            first_root
        );

        let (lower, higher) = tokio::join!(
            store.retire_view(ClusterViewId::new(cluster_id, 4)),
            store.retire_view(ClusterViewId::new(cluster_id, 5)),
        );
        lower.expect("publish lower concurrent retirement");
        assert!(higher.expect("publish higher concurrent retirement"));
        assert_eq!(
            store
                .retired_through_epoch_for(cluster_id)
                .expect("read concurrent retirement boundary"),
            Some(5)
        );
        assert_eq!(
            store.list_cluster_names().expect("list cluster names"),
            vec![(cluster_id, name)]
        );
    }

    /// Updating one metadata field must retain fields written by other topology paths.
    #[tokio::test]
    async fn cluster_view_metadata_updates_preserve_other_fields() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join("cluster-view-metadata-fields.redb");
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let view = ClusterViewId::new(cluster_id, 5);
        let store = ClusterViewStore::new(db, actor).expect("open cluster-view store");
        let name = ClusterNameRecord {
            name: "preserved-lineage".to_string(),
            updated_at_unix_ms: 10,
            actor_node_id: actor,
        };
        let node_count = count_record(view, 4, 11, actor, 2);

        assert!(
            store
                .upsert_cluster_name(cluster_id, &name)
                .await
                .expect("publish cluster name")
        );
        assert!(store.retire_view(view).await.expect("retire cluster view"));
        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &node_count)
                .await
                .expect("publish cluster node count")
        );

        let metadata = store
            .winning_cluster_metadata_for(cluster_id)
            .expect("read cluster metadata")
            .expect("cluster metadata row");
        assert_eq!(metadata.name, Some(name));
        assert_eq!(metadata.node_count, Some(node_count));
        assert_eq!(metadata.retired_through_epoch, Some(view.epoch));
    }

    /// A failed startup rebuild must preserve both valid metadata and the row that needs repair.
    #[tokio::test]
    async fn failed_cluster_view_rebuild_preserves_metadata() {
        let dir = tempdir().expect("tempdir");
        let db =
            Arc::new(Database::create(dir.path().join("cluster-view.redb")).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let view = ClusterViewId::new(cluster_id, 3);
        let store = ClusterViewStore::new(db.clone(), actor).expect("open cluster-view store");
        let name = ClusterNameRecord {
            name: "retained".to_string(),
            updated_at_unix_ms: 10,
            actor_node_id: actor,
        };
        store.write_active_view(view).expect("persist active view");
        store
            .upsert_cluster_name(cluster_id, &name)
            .await
            .expect("persist name");
        let bad_key = UuidKey::from(Uuid::new_v4());
        let removed_key = UuidKey::from(Uuid::new_v4());
        store
            .cluster_view_domain
            .remove(&removed_key)
            .await
            .expect("persist tombstone");
        let transaction = db.begin_write().expect("begin malformed-row fixture");
        {
            let mut values = transaction
                .open_table(ClusterViewDomainTables::values())
                .expect("open metadata values");
            values
                .insert(bad_key.as_ref(), b"invalid register".as_slice())
                .expect("insert malformed row");
        }
        transaction.commit().expect("commit malformed row");

        assert!(store.rebuild_cluster_view_domain_mst().await.is_err());

        assert_eq!(
            store
                .read_persisted_cluster_view()
                .expect("read active view")
                .active_view,
            Some(view)
        );
        assert_eq!(
            store
                .winning_cluster_metadata_for(cluster_id)
                .expect("read retained metadata")
                .expect("metadata exists")
                .name,
            Some(name)
        );
        assert!(
            store
                .cluster_view_domain
                .has_tombstone(&removed_key)
                .expect("read retained tombstone")
        );
        let transaction = db.begin_read().expect("read metadata after failure");
        let values = transaction
            .open_table(ClusterViewDomainTables::values())
            .expect("open metadata values");
        assert_eq!(
            values
                .get(bad_key.as_ref())
                .expect("read malformed row")
                .expect("row was preserved")
                .value(),
            b"invalid register"
        );
    }

    /// Reopening the cluster-view store should decode Cap'n Proto rows from Redb.
    #[tokio::test]
    async fn cluster_view_store_reopens_capnp_rows() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-reopen-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let active_view = ClusterViewId::new(cluster_id, 3);
        let name = ClusterNameRecord {
            name: "edge".to_string(),
            updated_at_unix_ms: 1_776_000_001_001,
            actor_node_id: actor,
        };
        let count = count_record(active_view, 5, 1_776_000_001_002, actor, 17);

        {
            let store = ClusterViewStore::new(db.clone(), actor).expect("open cluster-view store");
            store
                .write_active_view(active_view)
                .expect("write active view");
            store
                .upsert_cluster_name(cluster_id, &name)
                .await
                .expect("upsert cluster name");
            store
                .upsert_cluster_node_count(cluster_id, &count)
                .await
                .expect("upsert node count");
        }

        let store = ClusterViewStore::new(db, actor).expect("reopen cluster-view store");
        store
            .rebuild_cluster_view_domain_mst()
            .await
            .expect("rebuild cluster-view metadata MST");

        assert_eq!(
            store
                .read_persisted_cluster_view()
                .expect("read persisted cluster view")
                .active_view,
            Some(active_view)
        );
        let metadata = store
            .list_cluster_metadata()
            .expect("list cluster metadata");
        assert_eq!(
            metadata,
            vec![(
                cluster_id,
                ClusterViewMetadataRecord {
                    name: Some(name),
                    node_count: Some(count),
                    retired_through_epoch: None,
                },
            )]
        );
    }

    /// A local rename should advance past a same-millisecond row from a higher actor id.
    #[tokio::test]
    async fn local_name_timestamp_advances_observed_cross_actor_name() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir.path().join(format!(
            "cluster-view-name-cross-actor-{}.redb",
            Uuid::new_v4()
        ));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let local_actor = Uuid::from_u128(1);
        let remote_actor = Uuid::from_u128(2);
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let store = ClusterViewStore::new(db, local_actor).expect("open cluster-view store");
        let initial = ClusterNameRecord {
            name: "split-name".to_string(),
            updated_at_unix_ms: 10,
            actor_node_id: remote_actor,
        };

        assert!(
            store
                .upsert_cluster_name(cluster_id, &initial)
                .await
                .expect("insert split name")
        );

        let renamed = ClusterNameRecord {
            name: "manual-name".to_string(),
            updated_at_unix_ms: store
                .next_cluster_name_timestamp_for(cluster_id, 10)
                .expect("select local rename timestamp"),
            actor_node_id: local_actor,
        };
        assert!(
            store
                .upsert_cluster_name(cluster_id, &renamed)
                .await
                .expect("replace split name")
        );
        assert_eq!(
            store.list_cluster_names().expect("list cluster names"),
            vec![(cluster_id, renamed)]
        );
    }

    /// Same-count updates should still advance the conflict-resolution fence when newer.
    #[tokio::test]
    async fn cluster_node_count_upsert_keeps_newer_observation_as_fence() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-count-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let source_view = ClusterViewId::new(cluster_id, 1);
        let store = ClusterViewStore::new(db, actor).expect("open cluster-view store");

        let first = count_record(source_view, 3, 10, actor, 1);
        let refreshed = count_record(source_view, 3, 20, Uuid::new_v4(), 2);
        let stale_arrival = count_record(source_view, 2, 15, Uuid::new_v4(), 2);
        let changed = count_record(source_view, 2, 30, actor, 3);

        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &first)
                .await
                .expect("insert first count")
        );
        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &refreshed)
                .await
                .expect("refresh same count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read refreshed winning count"),
            Some(refreshed.clone())
        );

        assert!(
            !store
                .upsert_cluster_node_count(cluster_id, &stale_arrival)
                .await
                .expect("reject stale count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read winning count after stale arrival"),
            Some(refreshed)
        );

        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &changed)
                .await
                .expect("replace changed count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read changed winning count"),
            Some(changed)
        );
    }

    /// Node-count metadata from the summarized cluster lineage should beat newer outside guesses.
    #[tokio::test]
    async fn authoritative_cluster_node_count_wins_over_cross_view_record() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-authority-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let authoritative_view = ClusterViewId::new(cluster_id, 1);
        let outsider_view = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), 1);
        let store = ClusterViewStore::new(db, actor).expect("open cluster-view store");

        let authoritative = count_record(authoritative_view, 1, 10, actor, 1);
        let outsider = count_record(outsider_view, 2, 20, Uuid::new_v4(), 1);

        store
            .cluster_view_domain
            .upsert(
                &UuidKey::from(cluster_id.to_uuid()),
                ClusterViewMetadataRecord {
                    name: None,
                    node_count: Some(outsider),
                    retired_through_epoch: None,
                },
            )
            .await
            .expect("insert outside count through raw metadata domain");
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("outside count should be ignored"),
            None
        );
        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &authoritative)
                .await
                .expect("authoritative count replaces outside count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read authoritative winning count"),
            Some(authoritative)
        );
    }

    /// Same-node count changes in the same millisecond should still move forward.
    #[tokio::test]
    async fn actor_membership_generation_breaks_same_timestamp_count_ties() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-generation-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor = Uuid::new_v4();
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let source_view = ClusterViewId::new(cluster_id, 1);
        let store = ClusterViewStore::new(db, actor).expect("open cluster-view store");

        let stale = count_record(source_view, 2, 10, actor, 1);
        let fresh = count_record(source_view, 1, 10, actor, 2);

        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &stale)
                .await
                .expect("insert stale count")
        );
        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &fresh)
                .await
                .expect("fresh generation replaces stale same-timestamp count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read fresh winning count"),
            Some(fresh)
        );
    }

    /// Local replacement timestamps must beat same-millisecond rows from other actors.
    #[tokio::test]
    async fn local_publish_timestamp_advances_observed_cross_actor_count() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-cross-actor-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let actor_a = Uuid::from_u128(1);
        let actor_b = Uuid::from_u128(2);
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let source_view = ClusterViewId::new(cluster_id, 1);
        let store = ClusterViewStore::new(db, actor_a).expect("open cluster-view store");

        let stale = count_record(source_view, 2, 10, actor_b, 1);
        store
            .cluster_view_domain
            .upsert(
                &UuidKey::from(cluster_id.to_uuid()),
                ClusterViewMetadataRecord {
                    name: None,
                    node_count: Some(stale.clone()),
                    retired_through_epoch: None,
                },
            )
            .await
            .expect("insert stale count through raw metadata domain");

        let fresh = count_record(
            source_view,
            1,
            ClusterNodeCountRecord::next_publish_timestamp_after(Some(&stale), source_view, 10),
            actor_a,
            2,
        );
        assert!(
            store
                .upsert_cluster_node_count(cluster_id, &fresh)
                .await
                .expect("fresh cross-actor count should replace stale same-timestamp count")
        );
        assert_eq!(
            store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read fresh winning count"),
            Some(fresh)
        );
    }

    /// Survivor leave counts should beat stale split counts written in the same millisecond.
    #[tokio::test]
    async fn survivor_membership_generation_wins_same_millisecond_stale_count() {
        let dir = tempdir().expect("tempdir");
        let db_path = dir
            .path()
            .join(format!("cluster-view-leave-count-{}.redb", Uuid::new_v4()));
        let db = Arc::new(Database::create(db_path).expect("create db"));
        let survivor_actor = Uuid::from_u128(1);
        let left_actor = Uuid::from_u128(u128::MAX);
        let cluster_id = ClusterId::from_uuid(Uuid::new_v4());
        let source_view = ClusterViewId::new(cluster_id, 1);
        let survivor_store =
            ClusterViewStore::new(db.clone(), survivor_actor).expect("open survivor store");
        let left_store = ClusterViewStore::new(db, left_actor).expect("open left-peer store");

        let stale = count_record(source_view, 2, 10, left_actor, 1);
        let fresh = count_record(source_view, 1, 10, survivor_actor, 2);

        left_store
            .cluster_view_domain
            .upsert(
                &UuidKey::from(cluster_id.to_uuid()),
                ClusterViewMetadataRecord {
                    name: None,
                    node_count: Some(stale),
                    retired_through_epoch: None,
                },
            )
            .await
            .expect("insert stale split count from leaving peer");
        survivor_store
            .cluster_view_domain
            .upsert(
                &UuidKey::from(cluster_id.to_uuid()),
                ClusterViewMetadataRecord {
                    name: None,
                    node_count: Some(fresh.clone()),
                    retired_through_epoch: None,
                },
            )
            .await
            .expect("insert survivor leave count");

        assert_eq!(
            survivor_store
                .winning_cluster_node_count_for(cluster_id)
                .expect("read winning survivor count"),
            Some(fresh)
        );
    }
}
