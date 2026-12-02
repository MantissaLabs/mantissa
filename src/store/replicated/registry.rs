//! Registry for replicated CRDT stores keyed by sync domain.
//!
//! Sync, GC, and root-schema maintenance all need the same small set of
//! store operations across every replicated domain. This registry centralizes
//! the domain-to-store mapping so those callers can iterate or look up a store
//! without repeating large `Domain` match blocks.

use super::registry_catalog::{CatalogError, RegistryCatalog};
use crate::cluster::ClusterViewId;
use crate::store::replicated::agents::AgentStore;
use crate::store::replicated::cluster_operations::ClusterOperationDomainStore;
use crate::store::replicated::cluster_views::{ClusterViewDomainStore, ClusterViewStore};
use crate::store::replicated::ingress::IngressPoolStore;
use crate::store::replicated::jobs::JobStore;
use crate::store::replicated::networks::{
    NetworkAddressStore, NetworkAttachmentStore, NetworkPeerStore, NetworkSpecStore,
};
use crate::store::replicated::peers::PeersStore;
use crate::store::replicated::scheduler_digests::SchedulerDigestStore;
use crate::store::replicated::secret_key_sync::SecretMasterKeyStore;
use crate::store::replicated::secrets::SecretStore;
use crate::store::replicated::services::ServiceStore;
use crate::store::replicated::volumes::{
    ReplicatedVolumeCapacityRequestStore, ReplicatedVolumeGroupStatusStore,
    ReplicatedVolumePlanStore, VolumeNodeStore, VolumeSpecStore,
};
use crate::store::replicated::workloads::WorkloadStore;
use mantissa_protocol::sync::Domain;
use mantissa_store::adapter::RegAdapter;
use mantissa_store::codec::TombstoneRecord;
use mantissa_store::error::Error as StoreError;
use mantissa_store::gc::{GcBarrier, StoreGcPolicy, StoreGcReport};
use mantissa_store::mst_store::{
    CrdtMstStore, Entry, Registers, TombstonePruneFrontiers, Tombstones,
};
use mantissa_store::uuid_key::UuidKey;
use mantissa_store::{PageDigestRange, RowDigest, TableSet};
use merkle_search_tree::digest::Hasher as MstHasher;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

/// Opaque encoded register row used by the sync wire protocol.
pub type EncodedRegister = (Vec<u8>, Vec<u8>);

/// Batch of opaque encoded register rows used by the sync wire protocol.
pub type EncodedRegisters = Vec<EncodedRegister>;

/// Opaque encoded tombstone row used by the sync wire protocol.
pub type EncodedTombstone = (Vec<u8>, u64, Vec<u8>);

/// Batch of opaque encoded tombstone rows used by the sync wire protocol.
pub type EncodedTombstones = Vec<EncodedTombstone>;

/// Boxed future returned by object-safe replicated store operations.
pub type StoreFuture<'a, T> = Pin<Box<dyn Future<Output = T> + 'a>>;

/// Decoded register batch for one concrete CRDT adapter.
type DecodedRegisters<C> = Registers<UuidKey, <C as RegAdapter>::Reg>;

/// Decoded register and tombstone batch for one concrete CRDT adapter.
type DecodedDelta<C> = (DecodedRegisters<C>, Tombstones<UuidKey>);

/// Canonical full-sync domain set shared by all replicated-store callers.
pub const REPLICATED_DOMAINS: [Domain; 21] = [
    Domain::Peers,
    Domain::Workloads,
    Domain::Services,
    Domain::Jobs,
    Domain::Agents,
    Domain::Secrets,
    Domain::Networks,
    Domain::NetworkPeers,
    Domain::NetworkAttachments,
    Domain::NetworkAddresses,
    Domain::ClusterViews,
    Domain::Volumes,
    Domain::VolumeNodes,
    Domain::VolumePlans,
    Domain::VolumeGroupStatuses,
    Domain::VolumeCapacityRequests,
    Domain::SchedulerDigests,
    Domain::SecretMasterKeys,
    Domain::IngressPools,
    Domain::ClusterOperations,
    Domain::RegistryCatalog,
];

/// Returns the debug label associated with one replicated sync domain.
pub fn domain_label(domain: Domain) -> &'static str {
    match domain {
        Domain::Peers => "peers",
        Domain::Workloads => "workloads",
        Domain::Services => "services",
        Domain::Jobs => "jobs",
        Domain::Agents => "agents",
        Domain::Secrets => "secrets",
        Domain::SecretMasterKeys => "secret master keys",
        Domain::Networks => "networks",
        Domain::NetworkPeers => "network peers",
        Domain::NetworkAttachments => "network attachments",
        Domain::NetworkAddresses => "network address claims",
        Domain::ClusterViews => "cluster views",
        Domain::ClusterOperations => "cluster operations",
        Domain::Volumes => "volumes",
        Domain::VolumeNodes => "volume nodes",
        Domain::VolumePlans => "volume plans",
        Domain::VolumeGroupStatuses => "volume group statuses",
        Domain::VolumeCapacityRequests => "volume capacity requests",
        Domain::SchedulerDigests => "scheduler digests",
        Domain::IngressPools => "ingress pools",
        Domain::RegistryCatalog => "registry catalog",
    }
}

/// Maps a replicated sync domain to a stable compact key for in-memory indexes.
pub fn domain_key(domain: Domain) -> u16 {
    match domain {
        Domain::Peers => 0,
        Domain::Workloads => 1,
        Domain::Services => 2,
        Domain::Jobs => 3,
        Domain::Agents => 4,
        Domain::Secrets => 5,
        Domain::Networks => 6,
        Domain::NetworkPeers => 7,
        Domain::NetworkAttachments => 8,
        Domain::ClusterViews => 9,
        Domain::Volumes => 10,
        Domain::VolumeNodes => 11,
        Domain::VolumePlans => 12,
        Domain::VolumeGroupStatuses => 13,
        Domain::VolumeCapacityRequests => 18,
        Domain::SchedulerDigests => 14,
        Domain::SecretMasterKeys => 15,
        Domain::IngressPools => 16,
        Domain::ClusterOperations => 17,
        Domain::RegistryCatalog => 19,
        Domain::NetworkAddresses => 20,
    }
}

/// Object-safe surface shared by every replicated MST-backed domain store.
pub trait ReplicatedDomainStore: Send + Sync {
    /// Reads this store's current MST root at the requested semantic root schema.
    fn root_digest_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<[u8; 16]>>;

    /// Reads this store's page-range summary at the requested semantic root schema.
    fn page_range_summary_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<Vec<PageDigestRange>>>;

    /// Reads semantic row digests inside requested page ranges for delta filtering.
    fn row_digests_for_ranges<'a>(
        &'a self,
        want_ranges: &'a [PageDigestRange],
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<Vec<RowDigest>>>;

    /// Rebuilds this store's in-memory MST for the requested semantic root schema.
    fn rebuild_mst_from_disk_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<()>>;

    /// Loads this store's durable tombstone prune frontiers.
    fn load_tombstone_prune_frontiers(&self) -> mantissa_store::Result<TombstonePruneFrontiers>;

    /// Applies peer tombstone prune frontiers to this store.
    fn apply_tombstone_prune_frontiers<'a>(
        &'a self,
        frontiers: TombstonePruneFrontiers,
        view: Option<ClusterViewId>,
    ) -> StoreFuture<'a, mantissa_store::Result<usize>>;

    /// Exports and encodes deltas for the requested MST page ranges.
    fn export_delta_encoded<'a>(
        &'a self,
        want_ranges: &'a [PageDigestRange],
        have_rows: &'a [RowDigest],
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<(EncodedRegisters, EncodedTombstones)>>;

    /// Applies one incoming sync delta while its view still permits the durable write.
    fn apply_delta_encoded<'a>(
        &'a self,
        registers: EncodedRegisters,
        tombstones: EncodedTombstones,
        view: Option<ClusterViewId>,
    ) -> StoreFuture<'a, mantissa_store::Result<()>>;

    /// Runs tombstone GC on this store using a caller-provided safety barrier.
    fn garbage_collect_tombstones<'a>(
        &'a self,
        policy: &'a StoreGcPolicy,
        barrier: GcBarrier,
        now_unix_ms: u64,
    ) -> StoreFuture<'a, mantissa_store::Result<StoreGcReport>>;

    /// Runs MVReg compaction on this store using the domain's compaction ranker.
    fn compact_registers<'a>(
        &'a self,
        policy: &'a StoreGcPolicy,
    ) -> StoreFuture<'a, mantissa_store::Result<StoreGcReport>>;

    /// Emits a root debug dump when store debug dumping is enabled.
    fn debug_dump_root<'a>(&'a self, label: &'a str) -> StoreFuture<'a, ()>;

    /// Emits page-range debug dumps when store debug dumping is enabled.
    fn debug_dump_ranges<'a>(&'a self, label: &'a str, limit: usize) -> StoreFuture<'a, ()>;
}

impl<C, H, T> ReplicatedDomainStore for CrdtMstStore<C, H, T>
where
    C: RegAdapter<Key = UuidKey> + Send + Sync + 'static,
    H: MstHasher<16, C::Key>
        + MstHasher<16, Entry<C::Snapshot>>
        + Default
        + Clone
        + Send
        + Sync
        + 'static,
    C::Actor: Send + Sync,
    C::Snapshot: Send + Sync,
    T: TableSet + Send + Sync + 'static,
{
    /// Reads this store's current MST root at the requested semantic root schema.
    fn root_digest_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<[u8; 16]>> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::root_digest_at_version(self, root_schema_version).await
        })
    }

    /// Reads this store's page-range summary at the requested semantic root schema.
    fn page_range_summary_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<Vec<PageDigestRange>>> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::page_range_summary_at_version(self, root_schema_version).await
        })
    }

    /// Reads semantic row digests inside requested page ranges for delta filtering.
    fn row_digests_for_ranges<'a>(
        &'a self,
        want_ranges: &'a [PageDigestRange],
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<Vec<RowDigest>>> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::row_digests_for_ranges(self, want_ranges, root_schema_version)
                .await
        })
    }

    /// Rebuilds this store's in-memory MST for the requested semantic root schema.
    fn rebuild_mst_from_disk_at_version<'a>(
        &'a self,
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<()>> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::rebuild_mst_from_disk_at_version(self, root_schema_version)
                .await
        })
    }

    /// Loads this store's durable tombstone prune frontiers.
    fn load_tombstone_prune_frontiers(&self) -> mantissa_store::Result<TombstonePruneFrontiers> {
        CrdtMstStore::<C, H, T>::load_tombstone_prune_frontiers(self)
    }

    /// Checks the saved view before a peer's pruning decision can remove tombstones.
    fn apply_tombstone_prune_frontiers<'a>(
        &'a self,
        frontiers: TombstonePruneFrontiers,
        view: Option<ClusterViewId>,
    ) -> StoreFuture<'a, mantissa_store::Result<usize>> {
        Box::pin(async move {
            self.apply_tombstone_prune_frontiers_checked(frontiers, |tx| {
                view.map_or(Ok(()), |view| {
                    ClusterViewStore::require_write_view(tx, view)
                })
            })
            .await
        })
    }

    /// Exports and encodes deltas for the requested MST page ranges.
    fn export_delta_encoded<'a>(
        &'a self,
        want_ranges: &'a [PageDigestRange],
        have_rows: &'a [RowDigest],
        root_schema_version: u32,
    ) -> StoreFuture<'a, mantissa_store::Result<(EncodedRegisters, EncodedTombstones)>> {
        Box::pin(async move {
            let (registers, tombstones) =
                CrdtMstStore::<C, H, T>::export_page_ranges_delta_filtered(
                    self,
                    want_ranges,
                    have_rows,
                    root_schema_version,
                )
                .await?;
            let registers = CrdtMstStore::<C, H, T>::encode_register_delta(self, registers)?;
            Ok((registers, encode_tombstones(tombstones)))
        })
    }

    /// Checks the saved view in the same transaction that merges the peer's rows.
    fn apply_delta_encoded<'a>(
        &'a self,
        registers: EncodedRegisters,
        tombstones: EncodedTombstones,
        view: Option<ClusterViewId>,
    ) -> StoreFuture<'a, mantissa_store::Result<()>> {
        let decoded = decode_delta::<C>(registers, tombstones);
        Box::pin(async move {
            let (registers, tombstones) = decoded?;
            self.apply_delta_chunk_checked(registers, tombstones, |tx| {
                view.map_or(Ok(()), |view| {
                    ClusterViewStore::require_write_view(tx, view)
                })
            })
            .await
            .map_err(|error| Box::new(StoreError::from(error)))
        })
    }

    /// Runs tombstone GC on this store using a caller-provided safety barrier.
    fn garbage_collect_tombstones<'a>(
        &'a self,
        policy: &'a StoreGcPolicy,
        barrier: GcBarrier,
        now_unix_ms: u64,
    ) -> StoreFuture<'a, mantissa_store::Result<StoreGcReport>> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::garbage_collect_tombstones(self, policy, barrier, now_unix_ms)
                .await
        })
    }

    /// Runs MVReg compaction on this store using the domain's compaction ranker.
    fn compact_registers<'a>(
        &'a self,
        policy: &'a StoreGcPolicy,
    ) -> StoreFuture<'a, mantissa_store::Result<StoreGcReport>> {
        Box::pin(async move { CrdtMstStore::<C, H, T>::compact_registers(self, policy).await })
    }

    /// Emits a root debug dump when store debug dumping is enabled.
    fn debug_dump_root<'a>(&'a self, label: &'a str) -> StoreFuture<'a, ()> {
        Box::pin(async move { CrdtMstStore::<C, H, T>::debug_dump_root(self, label).await })
    }

    /// Emits page-range debug dumps when store debug dumping is enabled.
    fn debug_dump_ranges<'a>(&'a self, label: &'a str, limit: usize) -> StoreFuture<'a, ()> {
        Box::pin(async move {
            CrdtMstStore::<C, H, T>::debug_dump_ranges(self, label, limit).await;
        })
    }
}

/// Registry entry tying one sync domain to its replicated store handle.
#[derive(Clone)]
pub struct ReplicatedStoreEntry {
    pub domain: Domain,
    pub label: &'static str,
    pub store: Arc<dyn ReplicatedDomainStore>,
}

impl ReplicatedStoreEntry {
    /// Builds one registry entry for a concrete replicated domain store.
    pub fn new<S>(domain: Domain, store: Arc<S>) -> Self
    where
        S: ReplicatedDomainStore + 'static,
    {
        Self {
            domain,
            label: domain_label(domain),
            store,
        }
    }

    /// Builds a stable debug label for this domain and sync phase.
    pub fn dump_label(&self, prefix: &str) -> String {
        format!("{prefix}.{}", self.label)
    }
}

/// Shared registry of all replicated MST-backed domain stores.
#[derive(Clone)]
pub struct ReplicatedStoreRegistry {
    entries: Arc<[ReplicatedStoreEntry]>,
    catalog: RegistryCatalog,
}

impl ReplicatedStoreRegistry {
    /// Opens every sync domain in one view so tests can replay a peer's deltas against them.
    #[cfg(feature = "testkit")]
    pub fn for_test_view(
        stores: ReplicatedStoreHandles,
        database: &mantissa_store::database::Database,
        node: uuid::Uuid,
        view: ClusterViewId,
    ) -> Result<Self, CatalogError> {
        let catalog = RegistryCatalog::new(
            database,
            crate::cluster::ClusterViewState::new(view),
            node,
            Default::default(),
        )?;
        replicated_store_registry(stores, catalog).with_catalog_view(view)
    }

    /// Builds a replicated-store registry in canonical domain order.
    fn new(
        entries: impl IntoIterator<Item = ReplicatedStoreEntry>,
        catalog: RegistryCatalog,
    ) -> Self {
        let entries = entries.into_iter().collect::<Vec<_>>();
        debug_assert_eq!(
            entries
                .iter()
                .map(|entry| entry.domain)
                .collect::<Vec<_>>()
                .as_slice(),
            &REPLICATED_DOMAINS[..REPLICATED_DOMAINS.len() - 1],
            "replicated store registry should be built in canonical domain order"
        );
        Self {
            entries: entries.into(),
            catalog,
        }
    }

    /// Returns the catalog for local registry administration and workload resolution.
    pub fn catalog(&self) -> &RegistryCatalog {
        &self.catalog
    }

    /// Adds the tree for this view to a sync attempt and pins it for that attempt's lifetime.
    pub(crate) fn with_catalog_view(&self, view: ClusterViewId) -> Result<Self, CatalogError> {
        let mut entries = self.entries.to_vec();
        entries.push(self.catalog.sync_entry(view)?);

        Ok(Self {
            entries: entries.into(),
            catalog: self.catalog.clone(),
        })
    }

    /// Returns every replicated store entry in canonical sync order.
    pub fn entries(&self) -> &[ReplicatedStoreEntry] {
        &self.entries
    }

    /// Returns the replicated store entry for one sync domain.
    pub fn get(&self, domain: Domain) -> Option<&ReplicatedStoreEntry> {
        self.entries.iter().find(|entry| entry.domain == domain)
    }

    /// Returns the replicated store entry or a storage error if the registry is incomplete.
    pub fn require(&self, domain: Domain) -> mantissa_store::Result<&ReplicatedStoreEntry> {
        self.get(domain).ok_or_else(|| {
            Box::new(StoreError::Other(format!(
                "no replicated store registered for domain {domain:?}"
            )))
        })
    }

    /// Reads one domain's current MST root at the requested semantic root schema.
    pub async fn root_digest_at_version(
        &self,
        domain: Domain,
        root_schema_version: u32,
    ) -> mantissa_store::Result<[u8; 16]> {
        self.require(domain)?
            .store
            .root_digest_at_version(root_schema_version)
            .await
    }

    /// Reads one domain's page-range summary at the requested semantic root schema.
    pub async fn page_range_summary_at_version(
        &self,
        domain: Domain,
        root_schema_version: u32,
    ) -> mantissa_store::Result<Vec<PageDigestRange>> {
        self.require(domain)?
            .store
            .page_range_summary_at_version(root_schema_version)
            .await
    }

    /// Reads semantic row digests for one domain inside requested page ranges.
    pub async fn row_digests_for_ranges(
        &self,
        domain: Domain,
        want_ranges: &[PageDigestRange],
        root_schema_version: u32,
    ) -> mantissa_store::Result<Vec<RowDigest>> {
        self.require(domain)?
            .store
            .row_digests_for_ranges(want_ranges, root_schema_version)
            .await
    }

    /// Applies remote tombstone prune frontiers to one replicated domain store.
    pub async fn apply_tombstone_prune_frontiers(
        &self,
        domain: Domain,
        frontiers: TombstonePruneFrontiers,
        view: Option<ClusterViewId>,
    ) -> mantissa_store::Result<usize> {
        self.require(domain)?
            .store
            .apply_tombstone_prune_frontiers(frontiers, view)
            .await
    }

    /// Rebuilds every replicated in-memory MST for one semantic root schema.
    pub async fn rebuild_msts_for_root_schema_version(
        &self,
        root_schema_version: u32,
    ) -> mantissa_store::Result<()> {
        for entry in self.entries() {
            entry
                .store
                .rebuild_mst_from_disk_at_version(root_schema_version)
                .await?;
        }
        Ok(())
    }
}

/// Builds the replicated store registry from the concrete stores opened at bootstrap.
pub fn replicated_store_registry(
    stores: ReplicatedStoreHandles,
    catalog: RegistryCatalog,
) -> ReplicatedStoreRegistry {
    ReplicatedStoreRegistry::new(
        [
            ReplicatedStoreEntry::new(Domain::Peers, stores.peers),
            ReplicatedStoreEntry::new(Domain::Workloads, stores.workloads),
            ReplicatedStoreEntry::new(Domain::Services, stores.services),
            ReplicatedStoreEntry::new(Domain::Jobs, stores.jobs),
            ReplicatedStoreEntry::new(Domain::Agents, stores.agents),
            ReplicatedStoreEntry::new(Domain::Secrets, stores.secrets),
            ReplicatedStoreEntry::new(Domain::Networks, stores.networks),
            ReplicatedStoreEntry::new(Domain::NetworkPeers, stores.network_peers),
            ReplicatedStoreEntry::new(Domain::NetworkAttachments, stores.network_attachments),
            ReplicatedStoreEntry::new(Domain::NetworkAddresses, stores.network_addresses),
            ReplicatedStoreEntry::new(Domain::ClusterViews, stores.cluster_views),
            ReplicatedStoreEntry::new(Domain::Volumes, stores.volumes),
            ReplicatedStoreEntry::new(Domain::VolumeNodes, stores.volume_nodes),
            ReplicatedStoreEntry::new(Domain::VolumePlans, stores.volume_plans),
            ReplicatedStoreEntry::new(Domain::VolumeGroupStatuses, stores.volume_group_statuses),
            ReplicatedStoreEntry::new(
                Domain::VolumeCapacityRequests,
                stores.volume_capacity_requests,
            ),
            ReplicatedStoreEntry::new(Domain::SchedulerDigests, stores.scheduler_digests),
            ReplicatedStoreEntry::new(Domain::SecretMasterKeys, stores.secret_master_keys),
            ReplicatedStoreEntry::new(Domain::IngressPools, stores.ingress_pools),
            ReplicatedStoreEntry::new(Domain::ClusterOperations, stores.cluster_operations),
        ],
        catalog,
    )
}

/// Concrete replicated store handles needed to build a registry.
pub struct ReplicatedStoreHandles {
    pub peers: PeersStore,
    pub workloads: WorkloadStore,
    pub services: ServiceStore,
    pub jobs: JobStore,
    pub agents: AgentStore,
    pub secrets: SecretStore,
    pub secret_master_keys: SecretMasterKeyStore,
    pub networks: NetworkSpecStore,
    pub network_addresses: NetworkAddressStore,
    pub network_peers: NetworkPeerStore,
    pub network_attachments: NetworkAttachmentStore,
    pub cluster_views: ClusterViewDomainStore,
    pub cluster_operations: ClusterOperationDomainStore,
    pub volumes: VolumeSpecStore,
    pub volume_nodes: VolumeNodeStore,
    pub volume_plans: ReplicatedVolumePlanStore,
    pub volume_group_statuses: ReplicatedVolumeGroupStatusStore,
    pub volume_capacity_requests: ReplicatedVolumeCapacityRequestStore,
    pub scheduler_digests: SchedulerDigestStore,
    pub ingress_pools: IngressPoolStore,
}

/// Encodes tombstone rows into the compact sync wire representation.
fn encode_tombstones(tombstones: Tombstones<UuidKey>) -> EncodedTombstones {
    tombstones
        .into_iter()
        .map(|(key, tombstone)| {
            (
                key.as_ref().to_vec(),
                tombstone.sequence,
                tombstone.origin_actor,
            )
        })
        .collect()
}

/// Decodes one sync wire delta into typed register and tombstone rows.
fn decode_delta<C>(
    registers: EncodedRegisters,
    tombstones: EncodedTombstones,
) -> mantissa_store::Result<DecodedDelta<C>>
where
    C: RegAdapter<Key = UuidKey>,
{
    let registers = decode_registers::<C>(registers)?;
    let tombstones = decode_tombstones::<C>(tombstones)?;
    Ok((registers, tombstones))
}

/// Decodes opaque register payloads with the destination store adapter.
fn decode_registers<C>(registers: EncodedRegisters) -> mantissa_store::Result<DecodedRegisters<C>>
where
    C: RegAdapter<Key = UuidKey>,
{
    let mut decoded = Vec::with_capacity(registers.len());
    for (key_bytes, register_bytes) in registers {
        let key = UuidKey::try_from(key_bytes.as_slice())
            .map_err(|error| Box::new(StoreError::from(error)))?;
        let register = C::decode_reg(register_bytes.as_slice())?;
        decoded.push((key, register));
    }
    Ok(decoded)
}

/// Decodes opaque tombstone payloads with the destination store actor codec.
fn decode_tombstones<C>(
    tombstones: EncodedTombstones,
) -> mantissa_store::Result<Tombstones<UuidKey>>
where
    C: RegAdapter<Key = UuidKey>,
{
    let mut decoded = Vec::with_capacity(tombstones.len());
    for (key_bytes, sequence, origin_actor) in tombstones {
        let key = UuidKey::try_from(key_bytes.as_slice())
            .map_err(|error| Box::new(StoreError::from(error)))?;
        let actor = C::actor_from_bytes(origin_actor.as_slice())
            .map_err(|error| Box::new(StoreError::from(error)))?;
        decoded.push((
            key,
            TombstoneRecord::new(sequence, C::actor_to_bytes(&actor), 0),
        ));
    }
    Ok(decoded)
}
