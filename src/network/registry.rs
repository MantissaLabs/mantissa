use crate::cluster::ClusterViewId;
use crate::network::allocator::{AttachmentAllocation, allocate_overlay_address_avoiding};
use crate::network::defaults::{
    CidrBlock, CidrOverlapIndex, DefaultNetworkIpFamily, default_network_subnet_with_conflict_check,
};
use crate::network::types::{
    NetworkAttachmentState, NetworkAttachmentValue, NetworkPeerStateValue, NetworkSpecValue,
    compute_network_peer_state_id,
};
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::store::replicated::networks::{
    NetworkAttachmentStore, NetworkPeerStore, NetworkSpecStore,
};
use anyhow::{Context, Result, anyhow};
use chrono::{DateTime, Utc};
use mantissa_store::uuid_key::UuidKey;
use parking_lot::{RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

/// Orders one network's rows by task while allowing local writes to update the cache in place.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct NetworkAttachmentKey {
    task_id: Uuid,
    attachment_id: Uuid,
}

/// Lets task reconciliation find its networks without scanning every cluster attachment.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct TaskAttachmentKey {
    network_id: Uuid,
    attachment_id: Uuid,
}

/// Points an attachment ID back to its network and task indexes without copying the full row.
#[derive(Clone, Copy, Debug)]
struct AttachmentLocation {
    network_id: Uuid,
    task_id: Uuid,
}

/// Identifies one peer-state record within a network's sorted cache.
///
/// Records are returned in peer-name order. Peer names can repeat, so the record ID prevents two
/// peers with the same name from overwriting each other.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PeerStateSortKey {
    peer_name: String,
    // `NetworkPeerStateValue::id` identifies one peer on one network.
    peer_state_id: Uuid,
}

/// Identifies both map keys needed to find a cached peer-state record.
///
/// `network_id` selects the network map. `sort_key` selects the record inside that map. Keeping
/// both under the record ID lets deletion find the record when it receives only that ID.
#[derive(Clone, Debug)]
struct CachedPeerStateLocation {
    network_id: Uuid,
    sort_key: PeerStateSortKey,
}

/// Cached projections over network stores keyed by store generation.
struct NetworkRegistryCache {
    spec_generation: Option<u64>,
    specs_all: Vec<NetworkSpecValue>,
    spec_positions: HashMap<Uuid, usize>,
    active_subnet_index: CidrOverlapIndex,
    active_cidrs_by_spec: HashMap<Uuid, CidrBlock>,
    attachment_generation: u64,
    attachments_by_network: BTreeMap<Uuid, BTreeMap<NetworkAttachmentKey, NetworkAttachmentValue>>,
    attachment_locations: HashMap<Uuid, AttachmentLocation>,
    attachment_keys_by_task: HashMap<Uuid, Vec<TaskAttachmentKey>>,
    occupied_addresses_by_network: HashMap<Uuid, HashMap<IpAddr, usize>>,
    peer_generation: u64,
    // Groups records by network and keeps each network's records in peer-name order.
    peer_states_by_network: BTreeMap<Uuid, BTreeMap<PeerStateSortKey, NetworkPeerStateValue>>,
    // Finds both map keys for a record from its `NetworkPeerStateValue::id`.
    peer_state_location_by_id: HashMap<Uuid, CachedPeerStateLocation>,
    peer_counts: HashMap<Uuid, (u32, u32)>,
}

impl NetworkRegistryCache {
    /// Build an empty cache before any store reads are requested.
    fn new() -> Self {
        Self {
            spec_generation: None,
            specs_all: Vec::new(),
            spec_positions: HashMap::new(),
            active_subnet_index: CidrOverlapIndex::new(),
            active_cidrs_by_spec: HashMap::new(),
            attachment_generation: 0,
            attachments_by_network: BTreeMap::new(),
            attachment_locations: HashMap::new(),
            attachment_keys_by_task: HashMap::new(),
            occupied_addresses_by_network: HashMap::new(),
            peer_generation: 0,
            peer_states_by_network: BTreeMap::new(),
            peer_state_location_by_id: HashMap::new(),
            peer_counts: HashMap::new(),
        }
    }

    /// Add one active network spec subnet to the CIDR overlap index.
    fn add_active_subnet(&mut self, spec_id: Uuid, subnet: &str) {
        if let Ok(block) = self.active_subnet_index.insert_cidr(subnet) {
            self.active_cidrs_by_spec.insert(spec_id, block);
        }
    }

    /// Remove one active network spec subnet from the CIDR overlap index.
    fn remove_active_subnet(&mut self, spec_id: Uuid) {
        if let Some(block) = self.active_cidrs_by_spec.remove(&spec_id) {
            self.active_subnet_index.remove(block);
        }
    }

    /// Apply one locally written spec to initialized projections without reloading the store.
    fn apply_spec_upsert(&mut self, value: NetworkSpecValue) {
        if let Some(position) = self.spec_positions.get(&value.id).copied() {
            self.remove_active_subnet(value.id);
            self.specs_all[position] = value.clone();
        } else {
            self.spec_positions.insert(value.id, self.specs_all.len());
            self.specs_all.push(value.clone());
        }

        if let Some(subnet) = active_subnet_key(&value) {
            self.add_active_subnet(value.id, &subnet);
        }
    }

    /// Remove one locally deleted spec from initialized projections without reloading the store.
    fn apply_spec_remove(&mut self, id: Uuid) {
        if let Some(position) = self.spec_positions.remove(&id) {
            let existing = self.specs_all.swap_remove(position);
            if position < self.specs_all.len() {
                let moved_id = self.specs_all[position].id;
                self.spec_positions.insert(moved_id, position);
            }
            self.remove_active_subnet(existing.id);
        }
    }

    /// Clears and rebuilds the peer-state cache from values read from the store.
    fn replace_peer_states(&mut self, values: Vec<NetworkPeerStateValue>) {
        self.peer_states_by_network.clear();
        self.peer_state_location_by_id.clear();
        self.peer_counts.clear();

        for value in values {
            self.apply_peer_state_upsert(value);
        }
    }

    /// Adds or replaces one cached peer-state record and updates its network counts.
    fn apply_peer_state_upsert(&mut self, value: NetworkPeerStateValue) {
        // The store can contain concurrent versions of the same record. Use its ordering rules so
        // the cache exposes the same version as a direct store read.
        let cached_value_is_newer = self
            .peer_state_by_id(value.id)
            .is_some_and(|current| compare_peer_state_values(current, &value).is_gt());
        if cached_value_is_newer {
            return;
        }

        self.apply_peer_state_remove(value.id);

        let sort_key = PeerStateSortKey {
            peer_name: value.peer_name.clone(),
            peer_state_id: value.id,
        };
        // Save where this record was inserted. A later deletion provides only the record ID.
        self.peer_state_location_by_id.insert(
            value.id,
            CachedPeerStateLocation {
                network_id: value.network_id,
                sort_key: sort_key.clone(),
            },
        );

        let counts = self.peer_counts.entry(value.network_id).or_default();
        counts.0 = counts.0.saturating_add(1);
        if value.is_ready() {
            counts.1 = counts.1.saturating_add(1);
        }

        self.peer_states_by_network
            .entry(value.network_id)
            .or_default()
            .insert(sort_key, value);
    }

    /// Removes one cached peer-state record and updates its network's total and ready counts.
    fn apply_peer_state_remove(&mut self, peer_state_id: Uuid) {
        let Some(location) = self.peer_state_location_by_id.remove(&peer_state_id) else {
            return;
        };

        let (removed, network_is_empty) = self
            .peer_states_by_network
            .get_mut(&location.network_id)
            .map(|states| {
                let removed = states.remove(&location.sort_key);
                (removed, states.is_empty())
            })
            .unwrap_or((None, false));
        if network_is_empty {
            self.peer_states_by_network.remove(&location.network_id);
        }

        let Some(removed) = removed else {
            return;
        };
        let network_has_no_rows = match self.peer_counts.get_mut(&location.network_id) {
            Some(counts) => {
                counts.0 = counts.0.saturating_sub(1);
                if removed.is_ready() {
                    counts.1 = counts.1.saturating_sub(1);
                }
                counts.0 == 0
            }
            None => false,
        };
        if network_has_no_rows {
            self.peer_counts.remove(&location.network_id);
        }
    }

    /// Returns the cached record identified by `NetworkPeerStateValue::id`.
    fn peer_state_by_id(&self, peer_state_id: Uuid) -> Option<&NetworkPeerStateValue> {
        let location = self.peer_state_location_by_id.get(&peer_state_id)?;
        self.peer_states_by_network
            .get(&location.network_id)?
            .get(&location.sort_key)
    }

    /// Lists cached peer states for one network or for every network.
    ///
    /// Results are ordered by network ID and then peer name.
    fn list_peer_states(&self, network_filter: Option<Uuid>) -> Vec<NetworkPeerStateValue> {
        match network_filter {
            Some(network_id) => self
                .peer_states_by_network
                .get(&network_id)
                .map(|states| states.values().cloned().collect())
                .unwrap_or_default(),
            None => self
                .peer_states_by_network
                .values()
                .flat_map(|states| states.values().cloned())
                .collect(),
        }
    }

    /// Replace every attachment projection after replicated state changed outside this registry.
    fn replace_attachments(&mut self, values: Vec<NetworkAttachmentValue>) {
        self.attachments_by_network.clear();
        self.attachment_locations.clear();
        self.attachment_keys_by_task.clear();
        self.occupied_addresses_by_network.clear();

        for value in values {
            self.apply_attachment_upsert(value);
        }
    }

    /// Apply one successful local attachment write to every lookup used by runtime networking.
    fn apply_attachment_upsert(&mut self, value: NetworkAttachmentValue) {
        self.apply_attachment_remove(value.id);

        let network_key = NetworkAttachmentKey {
            task_id: value.task_id,
            attachment_id: value.id,
        };
        let task_key = TaskAttachmentKey {
            network_id: value.network_id,
            attachment_id: value.id,
        };
        self.attachment_locations.insert(
            value.id,
            AttachmentLocation {
                network_id: value.network_id,
                task_id: value.task_id,
            },
        );
        let task_keys = self
            .attachment_keys_by_task
            .entry(value.task_id)
            .or_default();
        let position = task_keys
            .binary_search(&task_key)
            .unwrap_or_else(|position| position);
        task_keys.insert(position, task_key);

        if let Some(address) = active_attachment_address(&value) {
            *self
                .occupied_addresses_by_network
                .entry(value.network_id)
                .or_default()
                .entry(address)
                .or_default() += 1;
        }

        self.attachments_by_network
            .entry(value.network_id)
            .or_default()
            .insert(network_key, value);
    }

    /// Remove one attachment from every projection after its store row was deleted or replaced.
    fn apply_attachment_remove(&mut self, attachment_id: Uuid) {
        let Some(location) = self.attachment_locations.remove(&attachment_id) else {
            return;
        };
        let network_key = NetworkAttachmentKey {
            task_id: location.task_id,
            attachment_id,
        };
        let task_key = TaskAttachmentKey {
            network_id: location.network_id,
            attachment_id,
        };

        let (removed, network_is_empty) = self
            .attachments_by_network
            .get_mut(&location.network_id)
            .map(|attachments| {
                let removed = attachments.remove(&network_key);
                (removed, attachments.is_empty())
            })
            .unwrap_or((None, false));
        if network_is_empty {
            self.attachments_by_network.remove(&location.network_id);
        }

        let task_index_is_empty = self
            .attachment_keys_by_task
            .get_mut(&location.task_id)
            .map(|keys| {
                if let Ok(position) = keys.binary_search(&task_key) {
                    keys.remove(position);
                }
                keys.is_empty()
            })
            .unwrap_or(false);
        if task_index_is_empty {
            self.attachment_keys_by_task.remove(&location.task_id);
        }

        if let Some(address) = removed.as_ref().and_then(active_attachment_address) {
            self.release_occupied_address(location.network_id, address);
        }
    }

    /// Decrement one occupied-address count without freeing an address still owned by another row.
    fn release_occupied_address(&mut self, network_id: Uuid, address: IpAddr) {
        let remove_network =
            if let Some(addresses) = self.occupied_addresses_by_network.get_mut(&network_id) {
                if let Some(owner_count) = addresses.get_mut(&address) {
                    *owner_count = owner_count.saturating_sub(1);
                    if *owner_count == 0 {
                        addresses.remove(&address);
                    }
                }
                addresses.is_empty()
            } else {
                false
            };
        if remove_network {
            self.occupied_addresses_by_network.remove(&network_id);
        }
    }

    /// Return one attachment by id from the single retained value collection.
    fn attachment(&self, attachment_id: Uuid) -> Option<&NetworkAttachmentValue> {
        let location = self.attachment_locations.get(&attachment_id)?;
        self.attachments_by_network
            .get(&location.network_id)?
            .get(&NetworkAttachmentKey {
                task_id: location.task_id,
                attachment_id,
            })
    }

    /// Clone attachments in the stable network, task, and attachment order exposed by the API.
    fn list_attachments(&self, network_filter: Option<Uuid>) -> Vec<NetworkAttachmentValue> {
        match network_filter {
            Some(network_id) => self
                .attachments_by_network
                .get(&network_id)
                .map(|attachments| attachments.values().cloned().collect())
                .unwrap_or_default(),
            None => self
                .attachments_by_network
                .values()
                .flat_map(|attachments| attachments.values().cloned())
                .collect(),
        }
    }

    /// Clone only the attachment rows belonging to one task in stable network order.
    fn list_attachments_for_task(&self, task_id: Uuid) -> Vec<NetworkAttachmentValue> {
        self.attachment_keys_by_task
            .get(&task_id)
            .into_iter()
            .flatten()
            .filter_map(|key| self.attachment(key.attachment_id).cloned())
            .collect()
    }
}

/// Return the assigned address only while an attachment must reserve it against new allocations.
fn active_attachment_address(value: &NetworkAttachmentValue) -> Option<IpAddr> {
    if matches!(value.state, NetworkAttachmentState::Removing) {
        return None;
    }
    value.assigned_ip.as_deref()?.parse().ok()
}

/// Return the exact-CIDR key used by default-subnet selection for active specs.
fn active_subnet_key(spec: &NetworkSpecValue) -> Option<String> {
    if spec.is_deleted() {
        return None;
    }

    let subnet = spec.subnet_cidr.trim();
    if subnet.is_empty() {
        None
    } else {
        Some(subnet.to_string())
    }
}

/// Registry providing ergonomic accessors around replicated network state.
#[derive(Clone)]
pub struct NetworkRegistry {
    #[cfg(target_os = "linux")]
    pub(super) local_database: Arc<mantissa_store::database::Database>,
    pub(crate) addresses: crate::network::claims::AddressRegistry,
    pub(crate) snat: crate::network::snat::ownership::Ownership,
    specs: NetworkSpecStore,
    peers: NetworkPeerStore,
    attachments: NetworkAttachmentStore,
    cache: Arc<RwLock<NetworkRegistryCache>>,
    exclusions: Arc<crate::network::snat::migration::AddressExclusions>,
}

impl NetworkRegistry {
    /// Construct a registry from the underlying CRDT-backed stores.
    pub fn new(
        specs: NetworkSpecStore,
        peers: NetworkPeerStore,
        attachments: NetworkAttachmentStore,
        addresses: crate::store::replicated::networks::NetworkAddressStore,
        database: Arc<mantissa_store::database::Database>,
    ) -> Result<Self> {
        Ok(Self {
            #[cfg(target_os = "linux")]
            local_database: database.clone(),
            snat: crate::network::snat::ownership::Ownership::new(
                addresses.clone(),
                database.clone(),
            ),
            addresses: crate::network::claims::AddressRegistry::new(addresses),
            specs,
            peers,
            attachments,
            cache: Arc::new(RwLock::new(NetworkRegistryCache::new())),
            exclusions: Arc::new(crate::network::snat::migration::AddressExclusions::load(
                database,
            )?),
        })
    }

    /// Share the local migration guard between workload, resolver and VIP allocation.
    pub(crate) fn address_exclusions(&self) -> &crate::network::snat::migration::AddressExclusions {
        &self.exclusions
    }

    /// Returns the current attachment-store change clock used to invalidate derived projections.
    pub fn attachment_change_clock(&self) -> u64 {
        self.attachments.change_clock()
    }

    /// Returns the current peer-state store change clock used to invalidate derived projections.
    pub fn peer_change_clock(&self) -> u64 {
        self.peers.change_clock()
    }

    /// Acquire a read guard for cached derived views.
    fn cache_read(&self) -> RwLockReadGuard<'_, NetworkRegistryCache> {
        self.cache.read()
    }

    /// Acquire a write guard for cached derived views.
    fn cache_write(&self) -> RwLockWriteGuard<'_, NetworkRegistryCache> {
        self.cache.write()
    }

    /// Refresh cached network-spec projections when the underlying store generation advanced.
    fn refresh_spec_cache_if_needed(&self) -> Result<()> {
        let generation = self.specs.change_clock();
        {
            let cache = self.cache_read();
            if cache.spec_generation == Some(generation) {
                return Ok(());
            }
        }

        let mut cache = self.cache_write();
        if cache.spec_generation == Some(generation) {
            return Ok(());
        }

        let (entries, _) = self
            .specs
            .load_all()
            .map_err(|e| anyhow!("network spec load_all failed: {e}"))?;

        let mut seen = HashSet::new();
        let mut specs = Vec::with_capacity(entries.len());
        let mut spec_positions = HashMap::new();
        let mut active_subnet_index = CidrOverlapIndex::new();
        let mut active_cidrs_by_spec = HashMap::new();
        for (key, snapshot) in entries {
            let id = key.to_uuid();
            if let Some(value) = snapshot.as_slice().last().cloned()
                && seen.insert(id)
            {
                if let Some(subnet) = active_subnet_key(&value)
                    && let Ok(block) = active_subnet_index.insert_cidr(&subnet)
                {
                    active_cidrs_by_spec.insert(id, block);
                }
                spec_positions.insert(id, specs.len());
                specs.push(value);
            }
        }

        cache.spec_generation = Some(generation);
        cache.specs_all = specs;
        cache.spec_positions = spec_positions;
        cache.active_subnet_index = active_subnet_index;
        cache.active_cidrs_by_spec = active_cidrs_by_spec;

        Ok(())
    }

    /// Write through a successful local spec upsert when the cached generation is current.
    fn write_through_spec_upsert_cache(
        &self,
        value: NetworkSpecValue,
        previous_generation: u64,
        generation: u64,
    ) {
        if generation != previous_generation.saturating_add(1) {
            return;
        }

        let mut cache = self.cache_write();
        if cache.spec_generation != Some(previous_generation) {
            return;
        }

        cache.apply_spec_upsert(value);
        cache.spec_generation = Some(generation);
    }

    /// Write through a successful local spec removal when the cached generation is current.
    fn write_through_spec_remove_cache(&self, id: Uuid, previous_generation: u64, generation: u64) {
        if generation != previous_generation.saturating_add(1) {
            return;
        }

        let mut cache = self.cache_write();
        if cache.spec_generation != Some(previous_generation) {
            return;
        }

        cache.apply_spec_remove(id);
        cache.spec_generation = Some(generation);
    }

    /// Refresh cached peer-state projections when the underlying store generation advanced.
    fn refresh_peer_cache_if_needed(&self) -> Result<()> {
        let generation = self.peers.change_clock();
        {
            let cache = self.cache_read();
            if cache.peer_generation == generation {
                return Ok(());
            }
        }

        let mut cache = self.cache_write();
        if cache.peer_generation == generation {
            return Ok(());
        }

        let (entries, _) = self
            .peers
            .load_all()
            .map_err(|e| anyhow!("network peer state load_all failed: {e}"))?;

        let mut states = Vec::with_capacity(entries.len());
        for (_key, snapshot) in entries {
            if let Some(value) = Self::select_latest_peer_state(snapshot.as_slice()) {
                states.push(value);
            }
        }

        cache.replace_peer_states(states);
        cache.peer_generation = generation;

        Ok(())
    }

    /// Updates the cache after a peer-state write when no other store write occurred concurrently.
    ///
    /// If another write occurred or the cache was already stale, this leaves its clock unchanged.
    /// The next read will then rebuild the cache from the store.
    fn update_peer_cache_after_single_write(
        &self,
        previous_generation: u64,
        generation: u64,
        update: impl FnOnce(&mut NetworkRegistryCache),
    ) {
        if generation != previous_generation.saturating_add(1) {
            return;
        }

        let mut cache = self.cache_write();
        if cache.peer_generation != previous_generation {
            return;
        }

        update(&mut cache);
        cache.peer_generation = generation;
    }

    /// Refresh cached attachment projections when the underlying store generation advanced.
    fn refresh_attachment_cache_if_needed(&self) -> Result<()> {
        let generation = self.attachments.change_clock();
        {
            let cache = self.cache_read();
            if cache.attachment_generation == generation {
                return Ok(());
            }
        }

        let mut cache = self.cache_write();
        if cache.attachment_generation == generation {
            return Ok(());
        }

        let (entries, _) = self
            .attachments
            .load_all()
            .map_err(|e| anyhow!("network attachment load_all failed: {e}"))?;

        let mut attachments = Vec::with_capacity(entries.len());
        for (_key, snapshot) in entries {
            if let Some(value) = select_best_attachment_value(snapshot.as_slice()) {
                attachments.push(value);
            }
        }

        cache.replace_attachments(attachments);
        cache.attachment_generation = generation;

        Ok(())
    }

    /// Keep attachment lookups current after one local write without rereading the whole store.
    fn write_through_attachment_upsert_cache(
        &self,
        value: NetworkAttachmentValue,
        previous_generation: u64,
        generation: u64,
    ) {
        if generation != previous_generation.saturating_add(1) {
            return;
        }

        let mut cache = self.cache_write();
        if cache.attachment_generation != previous_generation {
            return;
        }

        cache.apply_attachment_upsert(value);
        cache.attachment_generation = generation;
    }

    /// Keep attachment lookups current after one local delete without rereading the whole store.
    fn write_through_attachment_remove_cache(
        &self,
        id: Uuid,
        previous_generation: u64,
        generation: u64,
    ) {
        if generation != previous_generation.saturating_add(1) {
            return;
        }

        let mut cache = self.cache_write();
        if cache.attachment_generation != previous_generation {
            return;
        }

        cache.apply_attachment_remove(id);
        cache.attachment_generation = generation;
    }

    /// Divide a new overlay among members in the creator's view. Once saved,
    /// these shares stay valid even if the owners later lose contact.
    pub(crate) fn initialize_snat_owners(
        &self,
        spec: &mut NetworkSpecValue,
        peers: &crate::registry::Registry,
    ) -> Result<()> {
        if spec.driver != super::types::NetworkDriver::Vxlan || !spec.snat_owners.is_empty() {
            return Ok(());
        }

        let health = peers.health_monitor().snapshot();
        let mut members = peers.known_peers()?;
        members.retain(|member| health.get(member) != Some(&mantissa_health::Status::Down));
        members.sort_unstable();
        spec.snat_owners.push(*self.specs.local_actor());
        spec.snat_owners.extend(members);
        Ok(())
    }

    /// Upsert a network specification into the replicated store.
    pub async fn upsert_spec(&self, mut value: NetworkSpecValue) -> Result<()> {
        if value.driver == super::types::NetworkDriver::Vxlan && value.snat_owners.is_empty() {
            value.snat_owners.push(*self.specs.local_actor());
        }
        self.upsert_spec_in_view(value, None).await
    }

    /// Checks the origin view in the write transaction so delayed gossip cannot change a child view.
    pub(crate) async fn upsert_spec_in_view(
        &self,
        mut value: NetworkSpecValue,
        view: Option<ClusterViewId>,
    ) -> Result<()> {
        value.touch();
        let previous_generation = self.specs.change_clock();
        self.specs
            .update_value_checked(
                &UuidKey::from(value.id),
                |_| Some(value.clone()),
                |tx| {
                    view.map_or(Ok(()), |view| {
                        ClusterViewStore::require_write_view(tx, view)
                    })
                },
            )
            .await
            .map_err(|error| anyhow::Error::new(*error))
            .context("save network specification")?;
        let generation = self.specs.change_clock();
        self.write_through_spec_upsert_cache(value, previous_generation, generation);
        Ok(())
    }

    /// Saves controller changes only while the durable spec is still active and unchanged.
    ///
    /// Comparing under the store's mutation lock prevents normalization and ready promotion
    /// from overwriting a deletion or user update. Returns the saved spec for gossip.
    pub(super) async fn update_spec_if_current(
        &self,
        expected: &NetworkSpecValue,
        mut value: NetworkSpecValue,
    ) -> Result<Option<NetworkSpecValue>> {
        let previous_generation = self.specs.change_clock();
        let changed = self
            .specs
            .update_value(&UuidKey::from(value.id), |snapshot| {
                let current = snapshot.and_then(|snapshot| snapshot.as_slice().last());
                if current != Some(expected) || expected.is_deleted() {
                    return None;
                }

                value.touch();
                Some(value.clone())
            })
            .await
            .map_err(|e| anyhow!("conditional network spec update failed: {e}"))?;

        if !changed {
            return Ok(None);
        }

        self.write_through_spec_upsert_cache(
            value.clone(),
            previous_generation,
            self.specs.change_clock(),
        );
        Ok(Some(value))
    }

    /// Retrieve a network specification by identifier, returning the last committed value.
    pub fn get_spec(&self, id: Uuid) -> Result<Option<NetworkSpecValue>> {
        let key = UuidKey::from(id);
        let snapshot = self
            .specs
            .get_snapshot(&key)
            .map_err(|e| anyhow!("network spec lookup failed: {e}"))?;
        Ok(snapshot.and_then(|snap| snap.as_slice().last().cloned()))
    }

    /// List every known network specification, sorted alphabetically by name.
    pub fn list_specs(&self) -> Result<Vec<NetworkSpecValue>> {
        self.refresh_spec_cache_if_needed()?;
        let cache = self.cache_read();
        let mut specs = cache.specs_all.clone();
        specs.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(specs)
    }

    /// Select an unused deterministic default subnet using the active CIDR overlap index.
    pub fn unused_default_subnet(
        &self,
        name: &str,
        family: DefaultNetworkIpFamily,
    ) -> Result<String> {
        self.refresh_spec_cache_if_needed()?;
        let cache = self.cache_read();
        default_network_subnet_with_conflict_check(name, family, |candidate| {
            cache.active_subnet_index.overlaps_cidr(candidate)
        })
        .ok_or_else(|| anyhow!("no available default subnet for network '{name}'"))
    }

    /// Return true when `subnet` overlaps an active network other than the optional exclusion.
    pub fn subnet_overlaps_active(&self, subnet: &str, excluded_id: Option<Uuid>) -> Result<bool> {
        let block = CidrBlock::parse(subnet).map_err(anyhow::Error::msg)?;
        self.refresh_spec_cache_if_needed()?;
        let cache = self.cache_read();
        let mut count = cache.active_subnet_index.overlap_count(block);
        if let Some(excluded_id) = excluded_id
            && cache
                .active_cidrs_by_spec
                .get(&excluded_id)
                .is_some_and(|excluded| excluded.overlaps(block))
        {
            count = count.saturating_sub(1);
        }

        Ok(count > 0)
    }

    /// Retrieve the latest peer state entry for a specific network and peer identifier.
    pub fn get_peer_state(
        &self,
        network_id: Uuid,
        peer_id: Uuid,
    ) -> Result<Option<NetworkPeerStateValue>> {
        let key = UuidKey::from(compute_network_peer_state_id(network_id, peer_id));
        let snapshot = self
            .peers
            .get_snapshot(&key)
            .map_err(|e| anyhow!("network peer state lookup failed: {e}"))?;

        Ok(snapshot.and_then(|snap| Self::select_latest_peer_state(snap.as_slice())))
    }

    /// Retrieves a peer-state record by the ID derived from its network and peer IDs.
    pub fn get_peer_state_by_id(
        &self,
        peer_state_id: Uuid,
    ) -> Result<Option<NetworkPeerStateValue>> {
        let key = UuidKey::from(peer_state_id);
        let snapshot = self
            .peers
            .get_snapshot(&key)
            .map_err(|e| anyhow!("network peer state lookup by id failed: {e}"))?;

        Ok(snapshot.and_then(|snap| Self::select_latest_peer_state(snap.as_slice())))
    }

    /// Delete the specified network and cascade removal to its peer state entries.
    #[allow(dead_code)]
    pub async fn remove_spec(&self, id: Uuid) -> Result<()> {
        let previous_generation = self.specs.change_clock();
        self.specs
            .remove(&UuidKey::from(id))
            .await
            .map_err(|e| anyhow!("network spec remove failed: {e}"))?;
        let generation = self.specs.change_clock();
        self.write_through_spec_remove_cache(id, previous_generation, generation);
        self.remove_peer_states_for_network(id).await?;
        self.remove_attachments_for_network(id).await
    }

    /// Upsert a peer state entry tracking reconciliation of a network on a peer.
    pub async fn upsert_peer_state(&self, value: NetworkPeerStateValue) -> Result<()> {
        self.upsert_peer_state_in_view(value, None).await
    }

    /// Saves peer gossip only while its view can write, so it cannot restore a pruned peer row.
    pub(super) async fn upsert_peer_state_in_view(
        &self,
        mut value: NetworkPeerStateValue,
        view: Option<ClusterViewId>,
    ) -> Result<()> {
        value.touch();
        let previous_generation = self.peers.change_clock();
        self.peers
            .update_value_checked(
                &UuidKey::from(value.id),
                |_| Some(value.clone()),
                |tx| {
                    view.map_or(Ok(()), |view| {
                        ClusterViewStore::require_write_view(tx, view)
                    })
                },
            )
            .await
            .map_err(|error| anyhow::Error::new(*error))
            .context("save network peer state")?;
        let generation = self.peers.change_clock();
        self.update_peer_cache_after_single_write(previous_generation, generation, |cache| {
            cache.apply_peer_state_upsert(value)
        });
        Ok(())
    }

    /// Remove a single peer state entry.
    #[allow(dead_code)]
    pub async fn remove_peer_state(&self, peer_state_id: Uuid) -> Result<()> {
        self.remove_peer_state_in_view(peer_state_id, None).await
    }

    /// Rejects delayed removals before they can write a tombstone in the wrong view.
    pub(super) async fn remove_peer_state_in_view(
        &self,
        peer_state_id: Uuid,
        view: Option<ClusterViewId>,
    ) -> Result<()> {
        let previous_generation = self.peers.change_clock();
        self.peers
            .remove_checked(&UuidKey::from(peer_state_id), |tx| {
                view.map_or(Ok(()), |view| {
                    ClusterViewStore::require_write_view(tx, view)
                })
            })
            .await
            .map_err(|error| anyhow::Error::new(*error))
            .context("remove network peer state")?;
        let generation = self.peers.change_clock();
        self.update_peer_cache_after_single_write(previous_generation, generation, |cache| {
            cache.apply_peer_state_remove(peer_state_id)
        });
        Ok(())
    }

    /// Remove every peer state associated with a specific network.
    pub async fn remove_peer_states_for_network(&self, network_id: Uuid) -> Result<()> {
        let states = self.list_peer_states(Some(network_id))?;
        for state in states {
            self.remove_peer_state(state.id).await?;
        }
        Ok(())
    }

    /// Purges the local replica of peer-state rows owned by the provided peers without tombstones.
    ///
    /// Split-time isolation uses this to drop out-of-scope runtime state reversibly so later
    /// merge or anti-entropy can restore the rows from the retained partition.
    pub async fn purge_local_peer_states_for_peers(
        &self,
        peer_ids: &HashSet<Uuid>,
    ) -> Result<usize> {
        let states = self.list_peer_states(None)?;
        let mut removed = 0usize;
        for state in states {
            if !peer_ids.contains(&state.peer_id) {
                continue;
            }

            self.peers
                .purge_local(&UuidKey::from(state.id))
                .await
                .map_err(|e| anyhow!("network peer state purge_local failed: {e}"))?;
            removed = removed.saturating_add(1);
        }

        Ok(removed)
    }

    /// List peer state entries, optionally filtered by a specific network identifier.
    pub fn list_peer_states(
        &self,
        network_filter: Option<Uuid>,
    ) -> Result<Vec<NetworkPeerStateValue>> {
        self.refresh_peer_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache.list_peer_states(network_filter))
    }

    /// Collect remote peers that share at least one participating network with `local_peer_id`.
    ///
    /// WireGuard uses this derived set to avoid programming a cluster-wide full mesh. A remote peer
    /// is relevant only when both sides report the same VXLAN network as Configuring or Ready,
    /// which lets peers establish encrypted underlay before either side publishes dataplane
    /// readiness.
    pub fn wireguard_scope_peers(&self, local_peer_id: Uuid) -> Result<HashSet<Uuid>> {
        let vxlan_networks: HashSet<Uuid> = self
            .list_specs()?
            .into_iter()
            .filter(|spec| !spec.is_deleted() && spec.driver.requires_wireguard_underlay())
            .map(|spec| spec.id)
            .collect();
        if vxlan_networks.is_empty() {
            return Ok(HashSet::new());
        }

        self.refresh_peer_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(collect_shared_participating_peers(
            &cache.peer_states_by_network,
            local_peer_id,
            Some(&vxlan_networks),
        ))
    }

    /// Upsert an attachment record into the replicated store.
    pub async fn upsert_attachment(&self, mut value: NetworkAttachmentValue) -> Result<()> {
        value.touch();
        let previous_generation = self.attachments.change_clock();
        self.attachments
            .upsert(&UuidKey::from(value.id), value.clone())
            .await
            .map_err(|e| anyhow!("network attachment upsert failed: {e}"))?;
        let generation = self.attachments.change_clock();
        self.write_through_attachment_upsert_cache(value, previous_generation, generation);
        Ok(())
    }

    /// Remove a specific attachment record.
    pub async fn remove_attachment(&self, id: Uuid) -> Result<()> {
        let previous_generation = self.attachments.change_clock();
        self.attachments
            .remove(&UuidKey::from(id))
            .await
            .map_err(|e| anyhow!("network attachment remove failed: {e}"))?;
        let generation = self.attachments.change_clock();
        self.write_through_attachment_remove_cache(id, previous_generation, generation);
        Ok(())
    }

    /// Allocate one task address from the current attachment index without cloning its rows.
    ///
    /// The caller still serializes local allocation and persistence. Replicated writes advance the
    /// store clock, which forces this index to reload before another local address is selected.
    pub fn allocate_overlay_address(
        &self,
        network: &NetworkSpecValue,
        task_id: Uuid,
        attachment_id: Uuid,
    ) -> Result<AttachmentAllocation> {
        let network = self.exclusions.effective_spec(network);
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        let occupied = cache.occupied_addresses_by_network.get(&network.id);
        let current = cache.attachment(attachment_id);
        let excluded_address = current.and_then(active_attachment_address);
        let excluded_is_unique = excluded_address.is_some_and(|address| {
            occupied
                .and_then(|addresses| addresses.get(&address))
                .is_some_and(|owner_count| *owner_count == 1)
        });
        let occupied_count = occupied
            .map(HashMap::len)
            .unwrap_or(0)
            .saturating_sub(usize::from(excluded_is_unique)) as u128;

        let mut allocation = allocate_overlay_address_avoiding(
            &network,
            task_id,
            occupied_count,
            excluded_address,
            |address| {
                let Some(owner_count) = occupied.and_then(|addresses| addresses.get(address))
                else {
                    return false;
                };
                if Some(*address) == excluded_address {
                    *owner_count > 1
                } else {
                    true
                }
            },
        )?;

        if let Some(current) = current
            && current.assigned_ip.as_deref() == Some(allocation.assigned_ip.as_str())
            && let Some(mac) = &current.mac
        {
            allocation.mac_address.clone_from(mac);
        }

        Ok(allocation)
    }

    /// Return the attachment store root hash used to detect forwarding drift.
    pub async fn attachments_root_hex(&self) -> Result<String> {
        self.attachments.root_hex().await.map_err(Into::into)
    }

    /// Remove every attachment associated with a network.
    pub async fn remove_attachments_for_network(&self, network_id: Uuid) -> Result<()> {
        let attachments = self.list_attachments(Some(network_id))?;
        for attachment in attachments {
            self.remove_attachment(attachment.id).await?;
        }
        Ok(())
    }

    /// Purges the local replica of attachment rows owned by the provided nodes without tombstones.
    ///
    /// Split-time isolation uses this to drop out-of-scope attachment state reversibly so later
    /// merge or anti-entropy can restore those rows from the retained partition.
    pub async fn purge_local_attachments_for_nodes(
        &self,
        node_ids: &HashSet<Uuid>,
    ) -> Result<usize> {
        let attachments = self.list_attachments(None)?;
        let mut removed = 0usize;
        for attachment in attachments {
            if !node_ids.contains(&attachment.node_id) {
                continue;
            }

            self.attachments
                .purge_local(&UuidKey::from(attachment.id))
                .await
                .map_err(|e| anyhow!("network attachment purge_local failed: {e}"))?;
            removed = removed.saturating_add(1);
        }

        Ok(removed)
    }

    /// List attachment entries, optionally filtered by network identifier.
    pub fn list_attachments(
        &self,
        network_filter: Option<Uuid>,
    ) -> Result<Vec<NetworkAttachmentValue>> {
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache.list_attachments(network_filter))
    }

    /// Check every local version of an attachment, including one still being removed.
    /// A concurrent remote row can win projection while the local workload still has its link.
    pub(crate) fn check_snat_task_addresses(
        &self,
        network_id: Uuid,
        node_id: Uuid,
        blocks: &[crate::network::defaults::CidrBlock],
    ) -> Result<()> {
        for attachment in self.list_attachments(Some(network_id))? {
            let Some(snapshot) = self
                .attachments
                .get_snapshot(&UuidKey::from(attachment.id))
                .map_err(|error| anyhow!("read attachment versions for SNAT migration: {error}"))?
            else {
                continue;
            };

            for value in snapshot
                .as_slice()
                .iter()
                .filter(|value| value.node_id == node_id)
            {
                let Some(address) = &value.assigned_ip else {
                    continue;
                };
                let address: IpAddr = address.parse().context("invalid assigned task address")?;
                if blocks.iter().any(|block| block.contains_address(address)) {
                    anyhow::bail!("task {} still has address {address}", value.task_id);
                }
            }
        }

        Ok(())
    }

    /// Return the number of attachment rows associated with one network without cloning them.
    pub fn attachment_count(&self, network_id: Uuid) -> Result<usize> {
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache
            .attachments_by_network
            .get(&network_id)
            .map(BTreeMap::len)
            .unwrap_or(0))
    }

    /// List attachments bound to a specific task identifier.
    pub fn list_attachments_for_task(&self, task_id: Uuid) -> Result<Vec<NetworkAttachmentValue>> {
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache.list_attachments_for_task(task_id))
    }

    /// List attachment rows for a bounded set of task identifiers with one cache refresh.
    pub fn list_attachments_for_tasks(
        &self,
        task_ids: &HashSet<Uuid>,
    ) -> Result<HashMap<Uuid, Vec<NetworkAttachmentValue>>> {
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        let mut attachments = HashMap::with_capacity(task_ids.len());
        for task_id in task_ids {
            let rows = cache.list_attachments_for_task(*task_id);
            if !rows.is_empty() {
                attachments.insert(*task_id, rows);
            }
        }
        Ok(attachments)
    }

    /// Compute attachment counts grouped by network identifier.
    pub fn attachment_counts(&self) -> Result<HashMap<Uuid, usize>> {
        self.refresh_attachment_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache
            .attachments_by_network
            .iter()
            .map(|(network_id, attachments)| (*network_id, attachments.len()))
            .collect())
    }

    /// Compute aggregated peer readiness counts for every network.
    pub fn peer_counts(&self) -> Result<HashMap<Uuid, (u32, u32)>> {
        self.refresh_peer_cache_if_needed()?;
        let cache = self.cache_read();
        Ok(cache.peer_counts.clone())
    }

    /// Returns the deterministic peer-state record ID for one network and peer pair.
    #[allow(dead_code)]
    pub fn derive_peer_state_id(&self, network_id: Uuid, peer_id: Uuid) -> Uuid {
        compute_network_peer_state_id(network_id, peer_id)
    }

    /// Determine the most recent peer state to represent a replicated register snapshot so higher
    /// layers observe stable readiness counts even when concurrent MVReg values exist.
    fn select_latest_peer_state(
        snapshot: &[NetworkPeerStateValue],
    ) -> Option<NetworkPeerStateValue> {
        snapshot
            .iter()
            .max_by(|a, b| compare_peer_state_values(a, b))
            .cloned()
    }
}

/// Chooses between concurrent versions exactly as peer-state store compaction does.
fn compare_peer_state_values(
    left: &NetworkPeerStateValue,
    right: &NetworkPeerStateValue,
) -> Ordering {
    left.updated_at
        .cmp(&right.updated_at)
        .then_with(|| {
            left.state
                .precedence_rank()
                .cmp(&right.state.precedence_rank())
        })
        .then_with(|| left.cmp(right))
}

/// Picks the canonical attachment value from concurrent MVReg versions.
fn select_best_attachment_value(
    values: &[NetworkAttachmentValue],
) -> Option<NetworkAttachmentValue> {
    let mut best: Option<&NetworkAttachmentValue> = None;
    for value in values {
        match best {
            None => best = Some(value),
            Some(current) => {
                if should_prefer_attachment(current, value) {
                    best = Some(value);
                }
            }
        }
    }
    best.cloned()
}

/// Decide which attachment value should win when multiple updates exist.
fn should_prefer_attachment(
    current: &NetworkAttachmentValue,
    candidate: &NetworkAttachmentValue,
) -> bool {
    match (
        attachment_revision_timestamp(current),
        attachment_revision_timestamp(candidate),
    ) {
        (Some(current_rev), Some(candidate_rev)) => {
            if candidate_rev > current_rev {
                return true;
            } else if candidate_rev < current_rev {
                return false;
            }
        }
        (None, Some(_)) => return true,
        (Some(_), None) => return false,
        (None, None) => {}
    }

    match (
        parse_timestamp(&current.updated_at, &current.created_at),
        parse_timestamp(&candidate.updated_at, &candidate.created_at),
    ) {
        (Some(current_ts), Some(candidate_ts)) => {
            if candidate_ts > current_ts {
                return true;
            } else if candidate_ts < current_ts {
                return false;
            }
        }
        (None, Some(_)) => return true,
        (Some(_), None) => return false,
        (None, None) => {}
    }

    let current_rank = current.state.precedence_rank();
    let candidate_rank = candidate.state.precedence_rank();
    match candidate_rank.cmp(&current_rank) {
        Ordering::Greater => true,
        Ordering::Less => false,
        Ordering::Equal => {
            if candidate.traffic_published != current.traffic_published {
                candidate.traffic_published
            } else {
                candidate.node_id > current.node_id
            }
        }
    }
}

/// Extract a task revision timestamp from an attachment so reschedules win over stale removals.
fn attachment_revision_timestamp(attachment: &NetworkAttachmentValue) -> Option<DateTime<Utc>> {
    attachment
        .task_updated_at
        .as_deref()
        .and_then(parse_rfc3339)
}

/// Parse the best available attachment timestamp, preferring the latest update over creation.
fn parse_timestamp(updated_at: &str, created_at: &str) -> Option<DateTime<Utc>> {
    parse_rfc3339(updated_at).or_else(|| parse_rfc3339(created_at))
}

/// Parse one RFC3339 timestamp from replicated state, returning `None` for malformed legacy data.
fn parse_rfc3339(raw: &str) -> Option<DateTime<Utc>> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .ok()
}

/// Derive the remote peers that currently share a participating network with `local_peer_id`.
///
/// The input is keyed by network so overlapping scopes naturally collapse into one peer entry in
/// the returned set.
fn collect_shared_participating_peers(
    peer_states_by_network: &BTreeMap<Uuid, BTreeMap<PeerStateSortKey, NetworkPeerStateValue>>,
    local_peer_id: Uuid,
    network_filter: Option<&HashSet<Uuid>>,
) -> HashSet<Uuid> {
    let mut peers = HashSet::new();

    for (network_id, states) in peer_states_by_network {
        if let Some(filter) = network_filter
            && !filter.contains(network_id)
        {
            continue;
        }
        let local_participates = states
            .values()
            .any(|state| state.peer_id == local_peer_id && state.state.is_participating());
        if !local_participates {
            continue;
        }

        for state in states.values() {
            if state.peer_id == local_peer_id || !state.state.is_participating() {
                continue;
            }
            peers.insert(state.peer_id);
        }
    }

    peers
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::defaults::{CidrBlock, DefaultNetworkIpFamily, default_network_subnet};
    use crate::network::types::NetworkPeerState;
    use crate::network::types::{NetworkDriver, NetworkSpecDraft};
    use crate::store::replicated::networks::{
        open_network_address_store, open_network_attachment_store, open_network_peer_store,
        open_network_spec_store,
    };
    use mantissa_store::database::Database;
    use std::sync::Arc;
    use tempfile::tempdir;

    /// Builds one temporary registry so tests can exercise store-backed registry behavior.
    fn temp_registry() -> NetworkRegistry {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("network-registry.redb");
        let db = Arc::new(Database::create(path).expect("create db"));
        let actor = Uuid::new_v4();
        let specs = open_network_spec_store(db.clone(), actor).expect("open network spec store");
        let peers = open_network_peer_store(db.clone(), actor).expect("open network peer store");
        let attachments = open_network_attachment_store(db.clone(), actor)
            .expect("open network attachment store");
        NetworkRegistry::new(
            specs,
            peers,
            attachments,
            open_network_address_store(db.clone(), actor).expect("open address claims"),
            db,
        )
        .expect("restore local network state")
    }

    /// Builds one deterministic spec row used by registry projection tests.
    fn test_network_spec(name: &str, subnet_cidr: &str) -> NetworkSpecValue {
        NetworkSpecValue::new(NetworkSpecDraft {
            name: name.to_string(),
            description: String::new(),
            driver: NetworkDriver::Vxlan,
            subnet_cidr: subnet_cidr.to_string(),
            vni: 0,
            mtu: 0,
            sealed: false,
            bpf_programs: Vec::new(),
        })
    }

    /// Accepted controller updates must publish the saved timestamp and refresh cached listings.
    #[tokio::test]
    async fn conditional_spec_update_returns_saved_value_and_updates_cache() {
        let registry = temp_registry();
        let spec = test_network_spec("normalized", "10.42.0.0/24");
        registry.upsert_spec(spec.clone()).await.unwrap();
        let observed = registry.get_spec(spec.id).unwrap().unwrap();
        registry.list_specs().unwrap();
        let generation = registry.specs.change_clock();
        let mut normalized = observed.clone();
        normalized.vni = 1234;
        normalized.mtu = 1450;

        let saved = registry
            .update_spec_if_current(&observed, normalized)
            .await
            .unwrap()
            .expect("unchanged spec accepts normalization");

        assert_eq!(saved.vni, 1234);
        assert_eq!(saved.mtu, 1450);
        assert_eq!(registry.get_spec(spec.id).unwrap(), Some(saved.clone()));
        assert_eq!(registry.list_specs().unwrap(), vec![saved]);
        assert_eq!(registry.specs.change_clock(), generation + 1);
        assert_eq!(registry.cache_read().spec_generation, Some(generation + 1));
    }

    /// Check under the mutation lock so sync can save deletion or user settings before a queued write.
    #[tokio::test]
    async fn conditional_spec_update_preserves_changes_applied_while_waiting() {
        let registry = temp_registry();

        for deleted in [true, false] {
            let name = if deleted { "deleted" } else { "updated" };
            let spec = test_network_spec(name, "10.42.0.0/24");
            registry.upsert_spec(spec.clone()).await.unwrap();
            let observed = registry.get_spec(spec.id).unwrap().unwrap();
            registry.list_specs().unwrap();
            let mut normalized = observed.clone();
            normalized.vni = 1234;
            normalized.mtu = 1450;

            let key = UuidKey::from(spec.id);
            let mut current = observed.clone();
            if deleted {
                current.mark_deleted();
            } else {
                current.mtu = 1300;
                current.description = "newer user settings".to_string();
            }
            let mut register = registry.specs.get_reg(&key).unwrap().unwrap();
            register.write(Uuid::new_v4(), current.clone());

            // Hold the real store lock while the controller's update starts waiting.
            let sync = registry.specs.begin_delta_apply().await;
            let mut delayed =
                std::pin::pin!(registry.update_spec_if_current(&observed, normalized));
            std::future::poll_fn(|context| {
                use std::future::Future;
                assert!(delayed.as_mut().poll(context).is_pending());
                std::task::Poll::Ready(())
            })
            .await;

            sync.apply_chunk(vec![(key, register)], Vec::new()).unwrap();
            sync.commit().await.unwrap();
            let root = registry.specs.root_digest().await.unwrap();
            let generation = registry.specs.change_clock();

            assert_eq!(delayed.await.unwrap(), None);
            assert_eq!(registry.get_spec(spec.id).unwrap(), Some(current.clone()));
            assert_eq!(
                registry
                    .list_specs()
                    .unwrap()
                    .into_iter()
                    .find(|value| value.id == spec.id),
                Some(current),
            );
            assert_eq!(registry.specs.root_digest().await.unwrap(), root);
            assert_eq!(registry.specs.change_clock(), generation);
        }
    }

    /// A controller snapshot retained past physical removal must not recreate the network row.
    #[tokio::test]
    async fn conditional_spec_update_does_not_recreate_removed_spec() {
        let registry = temp_registry();
        let spec = test_network_spec("removed", "10.42.0.0/24");
        registry.upsert_spec(spec.clone()).await.unwrap();
        let observed = registry.get_spec(spec.id).unwrap().unwrap();
        registry.remove_spec(spec.id).await.unwrap();
        let root = registry.specs.root_digest().await.unwrap();
        let generation = registry.specs.change_clock();

        let saved = registry
            .update_spec_if_current(&observed, observed.clone())
            .await
            .unwrap();

        assert_eq!(saved, None);
        assert_eq!(registry.get_spec(spec.id).unwrap(), None);
        assert!(registry.list_specs().unwrap().is_empty());
        assert_eq!(registry.specs.root_digest().await.unwrap(), root);
        assert_eq!(registry.specs.change_clock(), generation);
    }

    /// Builds one attachment row for registry projection tests.
    fn test_attachment(network_id: Uuid, task_id: Uuid, node_id: Uuid) -> NetworkAttachmentValue {
        NetworkAttachmentValue::new(crate::network::types::NetworkAttachmentDraft {
            id: crate::network::types::compute_network_attachment_id(task_id, network_id),
            task_id,
            node_id,
            instance_id: format!("instance-{task_id}"),
            network_id,
            task_updated_at: None,
            requested_ip: None,
            assigned_ip: None,
            mac: None,
            state: crate::network::types::NetworkAttachmentState::Ready,
            error: None,
            traffic_published: false,
            service_name: None,
            template_name: None,
        })
    }

    /// Derive a broad IPv4 supernet that covers the generated default subnet.
    fn ipv4_supernet(cidr: &str) -> String {
        let mut octets = cidr.split('.');
        let first = octets.next().expect("first octet");
        let second = octets.next().expect("second octet");
        format!("{first}.{second}.0.0/16")
    }

    /// CIDR subnet selection writes local spec upserts through to its active-subnet index.
    #[tokio::test]
    async fn unused_default_subnet_updates_active_subnet_index_after_upsert() {
        let registry = temp_registry();
        let initial = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select initial subnet");
        let initial_generation = registry.specs.change_clock();

        registry
            .upsert_spec(test_network_spec("existing", &initial))
            .await
            .expect("upsert existing network");
        let generation = registry.specs.change_clock();

        {
            let cache = registry.cache_read();
            assert_eq!(cache.spec_generation, Some(generation));
            assert_eq!(generation, initial_generation + 1);
            let initial_block = CidrBlock::parse(&initial).expect("initial cidr");
            assert_eq!(cache.active_subnet_index.overlap_count(initial_block), 1);
        }

        let resolved = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select non-conflicting subnet");

        assert_ne!(initial, resolved);
    }

    /// CIDR subnet counts remain present until the last local duplicate is removed.
    #[tokio::test]
    async fn unused_default_subnet_updates_active_subnet_index_after_remove() {
        let registry = temp_registry();
        let initial = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select initial subnet");
        let first = test_network_spec("first", &initial);
        let second = test_network_spec("second", &initial);
        let first_id = first.id;
        let second_id = second.id;

        registry.upsert_spec(first).await.expect("upsert first");
        registry.upsert_spec(second).await.expect("upsert second");
        assert_ne!(
            initial,
            registry
                .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
                .expect("select non-conflicting subnet")
        );

        registry
            .remove_spec(first_id)
            .await
            .expect("remove first network");
        {
            let cache = registry.cache_read();
            let initial_block = CidrBlock::parse(&initial).expect("initial cidr");
            assert_eq!(cache.active_subnet_index.overlap_count(initial_block), 1);
        }

        registry
            .remove_spec(second_id)
            .await
            .expect("remove second network");
        {
            let cache = registry.cache_read();
            assert_eq!(cache.spec_generation, Some(registry.specs.change_clock()));
            let initial_block = CidrBlock::parse(&initial).expect("initial cidr");
            assert_eq!(cache.active_subnet_index.overlap_count(initial_block), 0);
        }

        let resolved = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select default subnet");

        assert_eq!(initial, resolved);
    }

    /// CIDR subnet selection probes away from a broader overlapping active subnet.
    #[tokio::test]
    async fn unused_default_subnet_skips_overlapping_network_subnets() {
        let registry = temp_registry();
        let initial = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select initial subnet");
        let supernet = ipv4_supernet(&initial);

        registry
            .upsert_spec(test_network_spec("existing", &supernet))
            .await
            .expect("upsert existing network");

        let resolved = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select non-overlapping subnet");

        assert_ne!(initial, resolved);
        assert!(
            !CidrBlock::parse(&resolved)
                .expect("resolved cidr")
                .overlaps(CidrBlock::parse(&supernet).expect("supernet cidr"))
        );
    }

    /// CIDR overlap checks ignore the current network id during explicit subnet updates.
    #[tokio::test]
    async fn subnet_overlap_check_excludes_requested_network_id() {
        let registry = temp_registry();
        let initial = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select initial subnet");
        let supernet = ipv4_supernet(&initial);
        let first = test_network_spec("first", &initial);
        let second = test_network_spec("second", &supernet);
        let first_id = first.id;
        let second_id = second.id;

        registry.upsert_spec(first).await.expect("upsert first");
        assert!(
            registry
                .subnet_overlaps_active(&supernet, None)
                .expect("check overlap")
        );
        assert!(
            !registry
                .subnet_overlaps_active(&supernet, Some(first_id))
                .expect("check self-excluded overlap")
        );

        registry.upsert_spec(second).await.expect("upsert second");
        assert!(
            registry
                .subnet_overlaps_active(&supernet, Some(first_id))
                .expect("check other overlap")
        );
        assert!(
            registry
                .subnet_overlaps_active(&initial, Some(second_id))
                .expect("check reciprocal overlap")
        );
    }

    /// CIDR subnet selection ignores deleted specs in its active-subnet index.
    #[tokio::test]
    async fn unused_default_subnet_ignores_deleted_network_subnets() {
        let registry = temp_registry();
        let initial = default_network_subnet(
            "alpha",
            std::iter::empty::<&str>(),
            DefaultNetworkIpFamily::Ipv4,
        )
        .expect("initial subnet");
        let mut deleted = test_network_spec("deleted", &initial);
        deleted.mark_deleted();

        registry
            .upsert_spec(deleted)
            .await
            .expect("upsert deleted network");

        let resolved = registry
            .unused_default_subnet("alpha", DefaultNetworkIpFamily::Ipv4)
            .expect("select default subnet");

        assert_eq!(initial, resolved);
    }

    /// Attachment counts should use the cached per-network projection without cloning rows.
    #[tokio::test]
    async fn attachment_count_tracks_network_projection() {
        let registry = temp_registry();
        let network_a = Uuid::new_v4();
        let network_b = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let task_a1 = Uuid::new_v4();
        let task_a2 = Uuid::new_v4();
        let task_b = Uuid::new_v4();
        let attachment_a1 = test_attachment(network_a, task_a1, node_id);

        assert_eq!(
            registry
                .attachment_count(network_a)
                .expect("count empty network"),
            0
        );

        registry
            .upsert_attachment(attachment_a1.clone())
            .await
            .expect("upsert first network attachment");
        registry
            .upsert_attachment(test_attachment(network_a, task_a2, node_id))
            .await
            .expect("upsert second network attachment");
        registry
            .upsert_attachment(test_attachment(network_b, task_b, node_id))
            .await
            .expect("upsert other network attachment");

        assert_eq!(
            registry
                .attachment_count(network_a)
                .expect("count first network"),
            2
        );
        assert_eq!(
            registry
                .attachment_count(network_b)
                .expect("count second network"),
            1
        );

        registry
            .remove_attachment(attachment_a1.id)
            .await
            .expect("remove first network attachment");

        assert_eq!(
            registry
                .attachment_count(network_a)
                .expect("count after remove"),
            1
        );
    }

    /// Attachment indexes must preserve the existing network and task lookup results.
    #[tokio::test]
    async fn attachment_indexes_preserve_filtered_lookup_order() {
        let registry = temp_registry();
        let network_a = Uuid::from_u128(1);
        let network_b = Uuid::from_u128(2);
        let shared_task = Uuid::from_u128(10);
        let other_task = Uuid::from_u128(11);
        let node_id = Uuid::from_u128(20);
        let attachment_a_shared = test_attachment(network_a, shared_task, node_id);
        let attachment_a_other = test_attachment(network_a, other_task, node_id);
        let attachment_b_shared = test_attachment(network_b, shared_task, node_id);

        for attachment in [
            attachment_b_shared.clone(),
            attachment_a_other.clone(),
            attachment_a_shared.clone(),
        ] {
            registry
                .upsert_attachment(attachment)
                .await
                .expect("upsert indexed attachment");
        }

        let attachment_ids = |rows: Vec<NetworkAttachmentValue>| {
            rows.into_iter().map(|row| row.id).collect::<Vec<_>>()
        };
        assert_eq!(
            attachment_ids(
                registry
                    .list_attachments(None)
                    .expect("list all attachments")
            ),
            vec![
                attachment_a_shared.id,
                attachment_a_other.id,
                attachment_b_shared.id,
            ]
        );
        assert_eq!(
            attachment_ids(
                registry
                    .list_attachments(Some(network_a))
                    .expect("list attachments by network")
            ),
            vec![attachment_a_shared.id, attachment_a_other.id]
        );
        assert_eq!(
            attachment_ids(
                registry
                    .list_attachments_for_task(shared_task)
                    .expect("list attachments by task")
            ),
            vec![attachment_a_shared.id, attachment_b_shared.id]
        );

        let by_task = registry
            .list_attachments_for_tasks(&HashSet::from([shared_task, other_task]))
            .expect("list attachments for task set");
        assert_eq!(
            attachment_ids(by_task[&shared_task].clone()),
            vec![attachment_a_shared.id, attachment_b_shared.id]
        );
        assert_eq!(
            attachment_ids(by_task[&other_task].clone()),
            vec![attachment_a_other.id]
        );
        assert_eq!(
            registry.attachment_counts().expect("count attachments"),
            HashMap::from([(network_a, 2), (network_b, 1)])
        );
    }

    /// Local attachment writes must update every cache view without waiting for a store reload.
    #[tokio::test]
    async fn local_attachment_writes_update_cached_views() {
        let registry = temp_registry();
        let network_id = Uuid::from_u128(1);
        let task_id = Uuid::from_u128(2);
        let node_id = Uuid::from_u128(3);
        let mut attachment = test_attachment(network_id, task_id, node_id);
        attachment.set_assignment(
            Some("10.90.0.10".to_string()),
            Some("02:00:00:00:00:10".to_string()),
        );
        assert!(
            registry
                .list_attachments(None)
                .expect("initialize attachment cache")
                .is_empty()
        );

        registry
            .upsert_attachment(attachment.clone())
            .await
            .expect("upsert attachment through registry");
        {
            let cache = registry.cache_read();
            assert_eq!(
                cache.attachment_generation,
                registry.attachments.change_clock()
            );
            let cached = cache.list_attachments(None);
            assert_eq!(cached.len(), 1);
            assert_eq!(cached[0].id, attachment.id);
            assert_eq!(
                cache.occupied_addresses_by_network[&network_id]
                    [&"10.90.0.10".parse::<IpAddr>().expect("parse address")],
                1
            );
        }

        registry
            .remove_attachment(attachment.id)
            .await
            .expect("remove attachment through registry");
        let cache = registry.cache_read();
        assert_eq!(
            cache.attachment_generation,
            registry.attachments.change_clock()
        );
        assert!(cache.list_attachments(None).is_empty());
        assert!(
            !cache
                .occupied_addresses_by_network
                .contains_key(&network_id)
        );
    }

    /// Peer writes keep filtered lists and readiness counts current without reloading the store.
    #[tokio::test]
    async fn peer_state_writes_update_initialized_cache() {
        let registry = temp_registry();
        let network_id = Uuid::from_u128(1);
        let peer_id = Uuid::from_u128(2);
        assert!(
            registry
                .list_peer_states(None)
                .expect("initialize peer cache")
                .is_empty()
        );

        registry
            .upsert_peer_state(NetworkPeerStateValue::new(
                network_id,
                peer_id,
                "peer-before-rename",
                NetworkPeerState::Configuring,
                None,
            ))
            .await
            .expect("insert configuring peer state");
        {
            let cache = registry.cache_read();
            assert_eq!(cache.peer_generation, registry.peers.change_clock());
            assert_eq!(cache.peer_counts.get(&network_id), Some(&(1, 0)));
            let states = cache.list_peer_states(Some(network_id));
            assert_eq!(states.len(), 1);
            assert_eq!(states[0].state, NetworkPeerState::Configuring);
        }

        registry
            .upsert_peer_state(NetworkPeerStateValue::new(
                network_id,
                peer_id,
                "peer-after-rename",
                NetworkPeerState::Ready,
                None,
            ))
            .await
            .expect("update ready peer state");
        {
            let cache = registry.cache_read();
            assert_eq!(cache.peer_generation, registry.peers.change_clock());
            assert_eq!(cache.peer_counts.get(&network_id), Some(&(1, 1)));
            let states = cache.list_peer_states(Some(network_id));
            assert_eq!(states.len(), 1);
            assert_eq!(states[0].peer_name, "peer-after-rename");
            assert_eq!(states[0].state, NetworkPeerState::Ready);
        }

        let peer_state_id = compute_network_peer_state_id(network_id, peer_id);
        registry
            .remove_peer_state(peer_state_id)
            .await
            .expect("remove peer state");
        let cache = registry.cache_read();
        assert_eq!(cache.peer_generation, registry.peers.change_clock());
        assert!(cache.list_peer_states(None).is_empty());
        assert!(!cache.peer_counts.contains_key(&network_id));
    }

    /// A store write that bypasses the registry makes the next read rebuild every peer lookup.
    #[tokio::test]
    async fn peer_cache_rebuilds_after_untracked_store_write() {
        let registry = temp_registry();
        assert!(
            registry
                .list_peer_states(None)
                .expect("initialize peer cache")
                .is_empty()
        );

        let network_id = Uuid::from_u128(1);
        let first = NetworkPeerStateValue::new(
            network_id,
            Uuid::from_u128(2),
            "peer-a",
            NetworkPeerState::Ready,
            None,
        );
        registry
            .peers
            .upsert(&UuidKey::from(first.id), first)
            .await
            .expect("write peer state outside registry");

        let second = NetworkPeerStateValue::new(
            network_id,
            Uuid::from_u128(3),
            "peer-b",
            NetworkPeerState::Ready,
            None,
        );
        registry
            .upsert_peer_state(second)
            .await
            .expect("write peer state through registry");
        assert_ne!(
            registry.cache_read().peer_generation,
            registry.peers.change_clock()
        );

        let states = registry
            .list_peer_states(Some(network_id))
            .expect("rebuild stale peer cache");
        assert_eq!(states.len(), 2);
        assert_eq!(
            registry.cache_read().peer_generation,
            registry.peers.change_clock()
        );
    }

    /// A duplicate address stays reserved until every attachment using it has been removed.
    #[tokio::test]
    async fn address_index_counts_duplicate_owners() {
        let registry = temp_registry();
        let network = test_network_spec("collision-test", "10.90.0.0/24");
        let node_id = Uuid::from_u128(10);
        let first_task = Uuid::from_u128(1);
        let preferred = crate::network::allocator::allocate_overlay_address(&network, first_task)
            .expect("allocate preferred address")
            .assigned_ip;
        let second_task = (2..10_000u128)
            .map(Uuid::from_u128)
            .find(|task_id| {
                crate::network::allocator::allocate_overlay_address(&network, *task_id)
                    .is_ok_and(|allocation| allocation.assigned_ip == preferred)
            })
            .expect("find a task with the same preferred address");

        let mut first = test_attachment(network.id, first_task, node_id);
        first.set_assignment(
            Some(preferred.clone()),
            Some("02:00:00:00:00:01".to_string()),
        );
        let mut second = test_attachment(network.id, second_task, node_id);
        second.set_assignment(
            Some(preferred.clone()),
            Some("02:00:00:00:00:02".to_string()),
        );
        registry
            .list_attachments(None)
            .expect("initialize attachment cache");
        registry
            .upsert_attachment(first.clone())
            .await
            .expect("upsert first address owner");
        registry
            .upsert_attachment(second.clone())
            .await
            .expect("upsert second address owner");

        let while_duplicated = registry
            .allocate_overlay_address(&network, second_task, second.id)
            .expect("allocate while another attachment owns the same address");
        assert_ne!(while_duplicated.assigned_ip, preferred);

        registry
            .remove_attachment(first.id)
            .await
            .expect("remove first address owner");
        let after_other_owner_removed = registry
            .allocate_overlay_address(&network, second_task, second.id)
            .expect("reuse the current attachment address");
        assert_eq!(after_other_owner_removed.assigned_ip, preferred);
    }

    /// Ensure the selector returns the entry with the most recent timestamp so readiness counts do
    /// not regress when older MVReg values remain in the snapshot.
    #[test]
    fn selects_newest_peer_state_by_timestamp() {
        let network_id = Uuid::new_v4();
        let peer_id = Uuid::new_v4();

        let mut older = NetworkPeerStateValue::new(
            network_id,
            peer_id,
            "peer-a",
            NetworkPeerState::Configuring,
            None,
        );
        older.updated_at = "2024-01-01T00:00:00Z".to_string();

        let mut newer = older.clone();
        newer.state = NetworkPeerState::Ready;
        newer.updated_at = "2025-01-01T00:00:00Z".to_string();

        let chosen =
            NetworkRegistry::select_latest_peer_state(&[older.clone(), newer.clone()]).unwrap();
        assert_eq!(chosen.state, NetworkPeerState::Ready);
        assert_eq!(chosen.updated_at, newer.updated_at);
    }

    /// Ensure the selector prefers Ready over Removing when timestamps are identical so deleting
    /// ghosts cannot suppress the readiness counters.
    #[test]
    fn prefers_ready_when_timestamps_match() {
        let network_id = Uuid::new_v4();
        let peer_id = Uuid::new_v4();

        let mut ready = NetworkPeerStateValue::new(
            network_id,
            peer_id,
            "peer-a",
            NetworkPeerState::Ready,
            None,
        );
        ready.updated_at = "2025-01-01T00:00:00Z".to_string();

        let mut removing = ready.clone();
        removing.state = NetworkPeerState::Removing;

        let chosen =
            NetworkRegistry::select_latest_peer_state(&[ready.clone(), removing.clone()]).unwrap();
        assert_eq!(chosen.state, NetworkPeerState::Ready);
    }

    /// Equal timestamps and states use the same full-record tie-breaker as store compaction.
    #[test]
    fn peer_state_selector_matches_store_tie_breaker() {
        let network_id = Uuid::new_v4();
        let peer_id = Uuid::new_v4();
        let mut first = NetworkPeerStateValue::new(
            network_id,
            peer_id,
            "peer-a",
            NetworkPeerState::Ready,
            None,
        );
        first.updated_at = "2025-01-01T00:00:00Z".to_string();

        let mut second = first.clone();
        second.peer_name = "peer-b".to_string();

        let chosen = NetworkRegistry::select_latest_peer_state(&[first, second.clone()])
            .expect("select tied peer state");
        assert_eq!(chosen, second);
    }

    /// Ensure attachment selection prefers published traffic state when revisions otherwise tie.
    #[test]
    fn published_attachment_wins_when_other_fields_tie() {
        let task_id = Uuid::new_v4();
        let network_id = Uuid::new_v4();
        let node_id = Uuid::new_v4();

        let mut unpublished =
            NetworkAttachmentValue::new(crate::network::types::NetworkAttachmentDraft {
                id: crate::network::types::compute_network_attachment_id(task_id, network_id),
                task_id,
                node_id,
                instance_id: "container-a".to_string(),
                network_id,
                task_updated_at: Some("2026-03-09T00:00:00Z".to_string()),
                requested_ip: Some("10.0.0.2".to_string()),
                assigned_ip: Some("10.0.0.2".to_string()),
                mac: Some("02:11:22:33:44:55".to_string()),
                state: crate::network::types::NetworkAttachmentState::Ready,
                error: None,
                traffic_published: false,
                service_name: Some("svc".to_string()),
                template_name: Some("backend".to_string()),
            });
        unpublished.updated_at = "2026-03-09T00:00:01Z".to_string();
        unpublished.created_at = "2026-03-09T00:00:00Z".to_string();

        let mut published = unpublished.clone();
        published.traffic_published = true;

        let chosen = select_best_attachment_value(&[unpublished, published]).unwrap();
        assert!(chosen.traffic_published);
    }

    /// Attachment MST roots must ignore timestamp-only variants so split/merge anti-entropy can
    /// converge once the replicated attachment state matches semantically.
    #[tokio::test]
    async fn attachment_root_ignores_timestamp_only_variants() {
        let left = temp_registry();
        let right = temp_registry();
        let task_id = Uuid::new_v4();
        let network_id = Uuid::new_v4();
        let node_id = Uuid::new_v4();
        let attachment_id =
            crate::network::types::compute_network_attachment_id(task_id, network_id);

        let mut first =
            NetworkAttachmentValue::new(crate::network::types::NetworkAttachmentDraft {
                id: attachment_id,
                task_id,
                node_id,
                instance_id: "container-a".to_string(),
                network_id,
                task_updated_at: Some("2026-04-10T00:00:00Z".to_string()),
                requested_ip: Some("10.0.0.2".to_string()),
                assigned_ip: Some("10.0.0.2".to_string()),
                mac: Some("02:11:22:33:44:55".to_string()),
                state: crate::network::types::NetworkAttachmentState::Ready,
                error: None,
                traffic_published: true,
                service_name: Some("svc".to_string()),
                template_name: Some("backend".to_string()),
            });
        first.created_at = "2026-04-10T00:00:01Z".to_string();
        first.updated_at = "2026-04-10T00:00:02Z".to_string();

        let mut second = first.clone();
        second.created_at = "2026-04-10T00:00:11Z".to_string();
        second.updated_at = "2026-04-10T00:00:12Z".to_string();

        left.attachments
            .upsert(&UuidKey::from(attachment_id), first)
            .await
            .expect("upsert left attachment");
        right
            .attachments
            .upsert(&UuidKey::from(attachment_id), second)
            .await
            .expect("upsert right attachment");

        assert_eq!(
            left.attachments_root_hex()
                .await
                .expect("left attachment root"),
            right
                .attachments_root_hex()
                .await
                .expect("right attachment root")
        );
    }

    /// Ensure overlapping participating networks collapse into one scoped WireGuard peer set.
    #[test]
    fn collects_participating_peers_sharing_local_networks() {
        let local_peer_id = Uuid::new_v4();
        let peer_a = Uuid::new_v4();
        let peer_b = Uuid::new_v4();
        let peer_c = Uuid::new_v4();
        let network_a = Uuid::new_v4();
        let network_b = Uuid::new_v4();
        let network_c = Uuid::new_v4();

        let mut cache = NetworkRegistryCache::new();
        for state in [
            NetworkPeerStateValue::new(
                network_a,
                local_peer_id,
                "local",
                NetworkPeerState::Ready,
                None,
            ),
            NetworkPeerStateValue::new(network_a, peer_a, "peer-a", NetworkPeerState::Ready, None),
            NetworkPeerStateValue::new(
                network_a,
                peer_b,
                "peer-b",
                NetworkPeerState::Configuring,
                None,
            ),
            NetworkPeerStateValue::new(
                network_b,
                local_peer_id,
                "local",
                NetworkPeerState::Ready,
                None,
            ),
            NetworkPeerStateValue::new(network_b, peer_a, "peer-a", NetworkPeerState::Ready, None),
            NetworkPeerStateValue::new(network_b, peer_b, "peer-b", NetworkPeerState::Error, None),
            NetworkPeerStateValue::new(
                network_c,
                local_peer_id,
                "local",
                NetworkPeerState::AwaitingSpec,
                None,
            ),
            NetworkPeerStateValue::new(network_c, peer_c, "peer-c", NetworkPeerState::Ready, None),
        ] {
            cache.apply_peer_state_upsert(state);
        }

        let peers =
            collect_shared_participating_peers(&cache.peer_states_by_network, local_peer_id, None);

        assert_eq!(peers.len(), 2);
        assert!(peers.contains(&peer_a));
        assert!(peers.contains(&peer_b));
        assert!(!peers.contains(&peer_c));
    }

    /// Split pruning should purge only the peer-state rows for evicted peers and keep others.
    #[tokio::test]
    async fn purge_local_peer_states_for_peers_keeps_retained_rows() {
        let registry = temp_registry();
        let network_id = Uuid::new_v4();
        let evicted_peer = Uuid::new_v4();
        let retained_peer = Uuid::new_v4();

        registry
            .upsert_peer_state(NetworkPeerStateValue::new(
                network_id,
                evicted_peer,
                "evicted",
                NetworkPeerState::Ready,
                None,
            ))
            .await
            .expect("upsert evicted peer state");
        registry
            .upsert_peer_state(NetworkPeerStateValue::new(
                network_id,
                retained_peer,
                "retained",
                NetworkPeerState::Ready,
                None,
            ))
            .await
            .expect("upsert retained peer state");

        let removed = registry
            .purge_local_peer_states_for_peers(&HashSet::from([evicted_peer]))
            .await
            .expect("purge local peer states");

        assert_eq!(removed, 1);
        let remaining = registry.list_peer_states(None).expect("list peer states");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].peer_id, retained_peer);
    }

    /// Split pruning should purge only the attachment rows for evicted nodes and keep others.
    #[tokio::test]
    async fn purge_local_attachments_for_nodes_keeps_retained_rows() {
        let registry = temp_registry();
        let network_id = Uuid::new_v4();
        let evicted_node = Uuid::new_v4();
        let retained_node = Uuid::new_v4();

        registry
            .upsert_attachment(NetworkAttachmentValue::new(
                crate::network::types::NetworkAttachmentDraft {
                    id: crate::network::types::compute_network_attachment_id(
                        Uuid::new_v4(),
                        network_id,
                    ),
                    task_id: Uuid::new_v4(),
                    node_id: evicted_node,
                    instance_id: "instance-a".to_string(),
                    network_id,
                    task_updated_at: None,
                    requested_ip: None,
                    assigned_ip: None,
                    mac: None,
                    state: crate::network::types::NetworkAttachmentState::Ready,
                    error: None,
                    traffic_published: false,
                    service_name: None,
                    template_name: None,
                },
            ))
            .await
            .expect("upsert evicted attachment");
        registry
            .upsert_attachment(NetworkAttachmentValue::new(
                crate::network::types::NetworkAttachmentDraft {
                    id: crate::network::types::compute_network_attachment_id(
                        Uuid::new_v4(),
                        network_id,
                    ),
                    task_id: Uuid::new_v4(),
                    node_id: retained_node,
                    instance_id: "instance-b".to_string(),
                    network_id,
                    task_updated_at: None,
                    requested_ip: None,
                    assigned_ip: None,
                    mac: None,
                    state: crate::network::types::NetworkAttachmentState::Ready,
                    error: None,
                    traffic_published: false,
                    service_name: None,
                    template_name: None,
                },
            ))
            .await
            .expect("upsert retained attachment");

        let removed = registry
            .purge_local_attachments_for_nodes(&HashSet::from([evicted_node]))
            .await
            .expect("purge local attachments");

        assert_eq!(removed, 1);
        let remaining = registry.list_attachments(None).expect("list attachments");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].node_id, retained_node);
    }
}
