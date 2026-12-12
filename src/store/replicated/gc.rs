//! Runtime garbage collection loop for replicated CRDT stores.
//!
//! The generic store can prune durable tombstone rows once a caller supplies a
//! safety barrier. This module is the daemon-side glue that turns sync progress
//! and the current active peer set into those barriers, then applies bounded
//! store-local GC one replicated domain at a time.

use crate::cluster::{ClusterViewId, ClusterViewState, RootSchemaState};
use crate::config::RuntimeStoreGcConfig;
use crate::registry::Registry;
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::store::replicated::registry::ReplicatedStoreEntry;
use crate::store::replicated::registry_catalog::{CatalogError, RegistryCatalog};
use crate::store::replicated::secret_key_sync::{
    SecretMasterKeyStore, SecretMasterKeySyncRecord, current_for_scope,
};
use crate::store::replicated::secrets::{SecretStore, referenced_master_key_ids};
use crate::sync::{SyncGcProgress, SyncStores, is_cluster_wide_domain};
use mantissa_protocol::sync::Domain;
use mantissa_store::gc::{GcBarrier, StoreGcReport};
use parking_lot::Mutex;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::task::JoinHandle;
use tokio::time::{self, MissedTickBehavior};
use tracing::{debug, error, trace};

/// Daemon task that periodically prunes safe tombstones from replicated stores.
#[derive(Clone)]
pub struct StoreGcRunner {
    stores: SyncStores,
    registry: Registry,
    progress: SyncGcProgress,
    cluster_view: ClusterViewState,
    root_schema: RootSchemaState,
    local_node_id: uuid::Uuid,
    cluster_view_store: ClusterViewStore,
    secrets: SecretStore,
    secret_master_keys: SecretMasterKeyStore,
    retired_scope_observed_at: Arc<Mutex<HashMap<ClusterViewId, u64>>>,
    config: RuntimeStoreGcConfig,
}

/// Dependencies needed to build the replicated store GC runner.
pub struct StoreGcRunnerInputs {
    pub stores: SyncStores,
    pub registry: Registry,
    pub progress: SyncGcProgress,
    pub cluster_view: ClusterViewState,
    pub root_schema: RootSchemaState,
    pub local_node_id: uuid::Uuid,
    pub cluster_view_store: ClusterViewStore,
    pub secrets: SecretStore,
    pub secret_master_keys: SecretMasterKeyStore,
    pub config: RuntimeStoreGcConfig,
}

impl StoreGcRunner {
    /// Builds the store GC runner from the already-wired runtime dependencies.
    pub fn new(inputs: StoreGcRunnerInputs) -> Self {
        Self {
            stores: inputs.stores,
            registry: inputs.registry,
            progress: inputs.progress,
            cluster_view: inputs.cluster_view,
            root_schema: inputs.root_schema,
            local_node_id: inputs.local_node_id,
            cluster_view_store: inputs.cluster_view_store,
            secrets: inputs.secrets,
            secret_master_keys: inputs.secret_master_keys,
            retired_scope_observed_at: Arc::new(Mutex::new(HashMap::new())),
            config: inputs.config,
        }
    }

    /// Spawns the periodic GC loop when storage GC is enabled.
    ///
    /// Bootstrap calls this after all stores, topology, and sync actors have
    /// been assembled. Returning `None` keeps disabled GC out of the task set
    /// entirely, which avoids idle timers in tests and minimal deployments.
    pub fn spawn(self) -> Option<JoinHandle<()>> {
        if !self.config.enabled {
            return None;
        }

        Some(tokio::task::spawn_local(async move {
            self.run().await;
        }))
    }

    /// Runs the periodic sweep loop until the task is aborted by shutdown.
    async fn run(self) {
        let jitter = initial_jitter(self.config.interval);
        if !jitter.is_zero() {
            time::sleep(jitter).await;
        }

        let mut interval = time::interval(self.config.interval);
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);

        loop {
            interval.tick().await;
            self.run_once().await;
        }
    }

    /// Executes one bounded GC pass across all replicated domains.
    ///
    /// The active peer snapshot is captured once per pass so every domain uses
    /// the same membership view for tombstone barriers. Register compaction does
    /// not need that barrier because it is propagated as a normal register merge.
    pub async fn run_once(&self) {
        let started_at = std::time::Instant::now();
        let mut pass_failed = false;
        let now_unix_ms = now_unix_ms();
        let active_view_remote_peers = match self.registry.known_peers() {
            Ok(peers) => Some(peers),
            Err(error) => {
                pass_failed = true;
                error!(target: "store.gc", "failed to load active peer snapshot: {error}");
                None
            }
        };
        let cluster_wide_remote_peers = match self.registry.known_peers_unscoped() {
            Ok(peers) => Some(peers),
            Err(error) => {
                pass_failed = true;
                error!(target: "store.gc", "failed to load cluster-wide peer snapshot: {error}");
                None
            }
        };
        let cluster_view = self.cluster_view.active_view();
        let root_schema_version = self.root_schema.supported_version();
        let pruned_progress = self
            .progress
            .retain_view_schema(cluster_view, root_schema_version);
        if pruned_progress > 0 {
            trace!(
                target: "store.gc",
                pruned_progress,
                %cluster_view,
                root_schema_version,
                "dropped stale sync GC progress entries"
            );
        }

        for entry in self.stores.entries() {
            let domain = entry.domain;
            let barrier_peers = if is_cluster_wide_domain(domain) {
                cluster_wide_remote_peers.as_ref()
            } else {
                active_view_remote_peers.as_ref()
            };
            if let Some(barrier_peers) = barrier_peers {
                let local_root_digest = match entry
                    .store
                    .root_digest_at_version(root_schema_version)
                    .await
                {
                    Ok(root_digest) => root_digest,
                    Err(error) => {
                        pass_failed = true;
                        error!(
                            target: "store.gc",
                            ?domain,
                            "failed to load local root for GC barrier: {error}"
                        );
                        continue;
                    }
                };
                let Some(barrier) = self.progress.barrier_for_domain(
                    barrier_peers.iter().copied(),
                    domain,
                    cluster_view,
                    root_schema_version,
                    local_root_digest,
                    now_unix_ms,
                ) else {
                    trace!(
                        target: "store.gc",
                        ?domain,
                        %cluster_view,
                        root_schema_version,
                        "skipping tombstone GC without complete sync barrier"
                    );
                    crate::observability::metrics::record_store_gc_skipped_domain(
                        domain,
                        "no_barrier",
                    );
                    continue;
                };

                let tombstones_pruned = match self
                    .garbage_collect_domain_tombstones(entry, barrier, now_unix_ms)
                    .await
                {
                    Ok(report) => {
                        let tombstones_pruned = report.tombstones_pruned;
                        self.trace_domain_report(domain, &report);
                        tombstones_pruned
                    }
                    Err(error) => {
                        pass_failed = true;
                        error!(
                            target: "store.gc",
                            ?domain,
                            "tombstone GC failed: {error}"
                        );
                        continue;
                    }
                };
                if tombstones_pruned > 0 {
                    continue;
                }
            } else {
                crate::observability::metrics::record_store_gc_skipped_domain(domain, "no_barrier");
                continue;
            }

            pass_failed |= self.compact_domain_registers_with_trace(entry).await;
        }
        if let (Some(active_view_remote_peers), Some(cluster_wide_remote_peers)) =
            (&active_view_remote_peers, &cluster_wide_remote_peers)
        {
            let owner =
                select_secret_master_key_gc_owner(self.local_node_id, cluster_wide_remote_peers);
            if owner == Some(self.local_node_id) {
                let prune_result = match self
                    .stores
                    .root_digest_at_version(Domain::Peers, root_schema_version)
                    .await
                {
                    Ok(peers_root_digest) => {
                        prune_unreferenced_secret_master_key_rows(
                            &self.secrets,
                            &self.secret_master_keys,
                            SecretMasterKeyGcContext {
                                progress: &self.progress,
                                catalog: self.stores.catalog(),
                                active_view_remote_peers,
                                cluster_wide_remote_peers,
                                cluster_view,
                                root_schema_version,
                                now_unix_ms,
                                peers_root_digest,
                                cluster_view_store: &self.cluster_view_store,
                                retired_scope_observed_at: &self.retired_scope_observed_at,
                                retired_scope_retention_ms: self
                                    .config
                                    .policy
                                    .tombstone_min_retention_ms,
                            },
                        )
                        .await
                    }
                    Err(error) => Err(error.into()),
                };
                match prune_result {
                    Ok(pruned) if pruned > 0 => {
                        debug!(
                            target: "store.gc",
                            pruned,
                            "pruned unreferenced secret master-key rows"
                        );
                    }
                    Ok(_) => {}
                    Err(error) => {
                        pass_failed = true;
                        error!(
                            target: "store.gc",
                            "secret master-key semantic GC failed: {error}"
                        );
                    }
                }
            } else if let Some(owner) = owner {
                trace!(
                    target: "store.gc",
                    owner = %owner,
                    local_node = %self.local_node_id,
                    %cluster_view,
                    "skipping secret master-key semantic GC on non-owner"
                );
            }
        }
        crate::observability::metrics::set_store_gc_last_duration(started_at.elapsed());
        crate::observability::metrics::record_store_gc_run(if pass_failed {
            "failure"
        } else {
            "success"
        });
    }

    /// Applies store-local tombstone GC to the backing store for one sync domain.
    async fn garbage_collect_domain_tombstones(
        &self,
        entry: &ReplicatedStoreEntry,
        barrier: GcBarrier,
        now_unix_ms: u64,
    ) -> mantissa_store::Result<StoreGcReport> {
        entry
            .store
            .garbage_collect_tombstones(&self.config.policy, barrier, now_unix_ms)
            .await
    }

    /// Applies register compaction to one sync domain and traces any work done.
    async fn compact_domain_registers_with_trace(&self, entry: &ReplicatedStoreEntry) -> bool {
        match entry.store.compact_registers(&self.config.policy).await {
            Ok(report) => {
                self.trace_domain_report(entry.domain, &report);
                false
            }
            Err(error) => {
                error!(
                    target: "store.gc",
                    domain = ?entry.domain,
                    "register compaction failed: {error}"
                );
                true
            }
        }
    }

    /// Emits one compact trace line for domains where a GC pass did work.
    fn trace_domain_report(&self, domain: Domain, report: &StoreGcReport) {
        crate::observability::metrics::record_store_gc_tombstones_pruned(
            domain,
            report.tombstones_pruned,
        );
        crate::observability::metrics::record_store_gc_registers_compacted(
            domain,
            report.registers_compacted,
        );
        if report.tombstones_scanned == 0
            && report.tombstones_pruned == 0
            && report.registers_scanned == 0
            && report.registers_compacted == 0
        {
            return;
        }

        debug!(
            target: "store.gc",
            ?domain,
            tombstones_scanned = report.tombstones_scanned,
            tombstones_pruned = report.tombstones_pruned,
            registers_scanned = report.registers_scanned,
            registers_compacted = report.registers_compacted,
            "store GC pass completed"
        );
    }
}

/// Selects the single node allowed to author semantic master-key GC for a view.
fn select_secret_master_key_gc_owner(
    local_node_id: uuid::Uuid,
    cluster_wide_remote_peers: &[uuid::Uuid],
) -> Option<uuid::Uuid> {
    let mut candidates = BTreeSet::new();
    candidates.insert(local_node_id);
    candidates.extend(cluster_wide_remote_peers.iter().copied());

    let mut best: Option<(uuid::Uuid, u128)> = None;
    for node_id in candidates {
        let score = secret_master_key_gc_owner_score(node_id);
        match best {
            None => best = Some((node_id, score)),
            Some((_, best_score)) if score > best_score => best = Some((node_id, score)),
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Computes the rendezvous score for semantic master-key GC ownership.
fn secret_master_key_gc_owner_score(node_id: uuid::Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"secret-master-key-gc");
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Convergence proof and active scope used by one semantic master-key GC pass.
struct SecretMasterKeyGcContext<'a> {
    progress: &'a SyncGcProgress,
    catalog: &'a RegistryCatalog,
    active_view_remote_peers: &'a [uuid::Uuid],
    cluster_wide_remote_peers: &'a [uuid::Uuid],
    cluster_view: crate::cluster::ClusterViewId,
    root_schema_version: u32,
    now_unix_ms: u64,
    peers_root_digest: [u8; 16],
    cluster_view_store: &'a ClusterViewStore,
    retired_scope_observed_at: &'a Mutex<HashMap<ClusterViewId, u64>>,
    retired_scope_retention_ms: u64,
}

/// Retire master key rows only after the active view agrees on both the
/// secrets and the published snapshots that could still use each key.
async fn prune_unreferenced_secret_master_key_rows(
    secrets: &SecretStore,
    secret_master_keys: &SecretMasterKeyStore,
    context: SecretMasterKeyGcContext<'_>,
) -> Result<usize, CatalogError> {
    let SecretMasterKeyGcContext {
        progress,
        catalog,
        active_view_remote_peers,
        cluster_wide_remote_peers,
        cluster_view,
        root_schema_version,
        now_unix_ms,
        peers_root_digest,
        cluster_view_store,
        retired_scope_observed_at,
        retired_scope_retention_ms,
    } = context;
    let Some(_peers_barrier) = progress.barrier_for_domain(
        cluster_wide_remote_peers.iter().copied(),
        Domain::Peers,
        cluster_view,
        root_schema_version,
        peers_root_digest,
        now_unix_ms,
    ) else {
        return Ok(0);
    };
    let cluster_views_root_digest = cluster_view_store
        .root_digest_at_version(root_schema_version)
        .await?;
    let Some(_cluster_views_barrier) = progress.barrier_for_domain(
        cluster_wide_remote_peers.iter().copied(),
        Domain::ClusterViews,
        cluster_view,
        root_schema_version,
        cluster_views_root_digest,
        now_unix_ms,
    ) else {
        return Ok(0);
    };
    let secrets_root_digest = secrets.root_digest_at_version(root_schema_version).await?;
    let Some(_secrets_barrier) = progress.barrier_for_domain(
        active_view_remote_peers.iter().copied(),
        Domain::Secrets,
        cluster_view,
        root_schema_version,
        secrets_root_digest,
        now_unix_ms,
    ) else {
        return Ok(0);
    };

    // A missing snapshot publication could be the last reference to an old key.
    let catalog_root = catalog
        .sync_entry(cluster_view)?
        .store
        .root_digest_at_version(root_schema_version)
        .await?;
    let Some(_catalog_barrier) = progress.barrier_for_domain(
        active_view_remote_peers.iter().copied(),
        Domain::RegistryCatalog,
        cluster_view,
        root_schema_version,
        catalog_root,
        now_unix_ms,
    ) else {
        return Ok(0);
    };

    let master_keys_root_digest = secret_master_keys
        .root_digest_at_version(root_schema_version)
        .await?;
    let Some(_master_keys_barrier) = progress.barrier_for_domain(
        cluster_wide_remote_peers.iter().copied(),
        Domain::SecretMasterKeys,
        cluster_view,
        root_schema_version,
        master_keys_root_digest,
        now_unix_ms,
    ) else {
        return Ok(0);
    };

    let Some(active_current) = current_for_scope(secret_master_keys, cluster_view)? else {
        return Ok(0);
    };

    let (rows, _) = secret_master_keys.load_all()?;
    let mut current_generation_by_scope = HashMap::new();
    let mut scope_cluster_ids = HashSet::new();
    let mut visible_scopes = HashSet::new();

    // Collect visible scopes and their latest current generations first. Rows can arrive in any
    // order, so the retention decision below must use the complete visible snapshot.
    for (_, snapshot) in &rows {
        for record in snapshot.as_slice() {
            match record {
                SecretMasterKeySyncRecord::Descriptor(descriptor) => {
                    scope_cluster_ids.insert(descriptor.scope_view.cluster_id);
                    visible_scopes.insert(descriptor.scope_view);
                }
                SecretMasterKeySyncRecord::Grant(grant) => {
                    scope_cluster_ids.insert(grant.descriptor.scope_view.cluster_id);
                    visible_scopes.insert(grant.descriptor.scope_view);
                }
                SecretMasterKeySyncRecord::Current(current) => {
                    scope_cluster_ids.insert(current.scope_view.cluster_id);
                    visible_scopes.insert(current.scope_view);
                    current_generation_by_scope
                        .entry(current.scope_view)
                        .and_modify(|generation: &mut u64| {
                            *generation = (*generation).max(current.generation);
                        })
                        .or_insert(current.generation);
                }
            }
        }
    }

    // Query only lineages represented in the master-key snapshot. The topology metadata domain
    // may contain a much longer cluster history than the keys still visible on this node.
    let mut retired_through_epoch_by_cluster = HashMap::with_capacity(scope_cluster_ids.len());
    for cluster_id in scope_cluster_ids {
        let retired_through_epoch = cluster_view_store
            .retired_through_epoch_for(cluster_id)
            .map_err(|error| Box::new(mantissa_store::error::Error::Io(error)))?;
        if let Some(retired_through_epoch) = retired_through_epoch {
            retired_through_epoch_by_cluster.insert(cluster_id, retired_through_epoch);
        }
    }

    // Secrets deliberately stay view-scoped, so one partition cannot prove that no sibling view
    // still references a retired source key. Defer semantic deletion until transition currents
    // show that every split scope except the local merged destination has been retired. At that
    // point normal view-scoped Secrets sync covers the reunited peer set.
    let live_current_scope_count = current_generation_by_scope
        .keys()
        .filter(|scope_view| {
            **scope_view == cluster_view
                || retired_through_epoch_by_cluster
                    .get(&scope_view.cluster_id)
                    .is_none_or(|retired_epoch| scope_view.epoch > *retired_epoch)
        })
        .count();
    if live_current_scope_count > 1 {
        return Ok(0);
    }

    // Retirement is durable deletion permission, not an immediate deletion frontier. Start the
    // retention clock only when this process observes both the retired view and its key rows.
    // A restart forgets this local clock and therefore extends retention conservatively.
    let mut retention_protected_scopes = HashSet::new();
    {
        let mut observed = retired_scope_observed_at.lock();
        observed.retain(|scope_view, _| visible_scopes.contains(scope_view));
        for scope_view in visible_scopes.iter().copied() {
            let retired = scope_view != cluster_view
                && retired_through_epoch_by_cluster
                    .get(&scope_view.cluster_id)
                    .is_some_and(|retired_epoch| scope_view.epoch <= *retired_epoch);
            if !retired {
                observed.remove(&scope_view);
                continue;
            }

            let first_observed_at = observed.entry(scope_view).or_insert(now_unix_ms);
            if now_unix_ms.saturating_sub(*first_observed_at) < retired_scope_retention_ms {
                retention_protected_scopes.insert(scope_view);
            }
        }
    }

    let scope_can_still_be_used = |scope_view: crate::cluster::ClusterViewId| {
        scope_view == cluster_view
            || retention_protected_scopes.contains(&scope_view)
            || retired_through_epoch_by_cluster
                .get(&scope_view.cluster_id)
                .is_none_or(|retired_epoch| scope_view.epoch > *retired_epoch)
    };
    let mut retained_key_ids = referenced_master_key_ids(secrets, catalog, cluster_view)?;
    retained_key_ids.insert(active_current.key_id);

    // Every current in an active or not-yet-retired scope is a root. Descriptor and grant rows at
    // or above the latest visible generation are also roots because publication intentionally
    // sends them before the corresponding current pointer.
    for (_, snapshot) in &rows {
        for record in snapshot.as_slice() {
            match record {
                SecretMasterKeySyncRecord::Descriptor(descriptor) => {
                    let current_generation = current_generation_by_scope
                        .get(&descriptor.scope_view)
                        .copied();
                    if scope_can_still_be_used(descriptor.scope_view)
                        && current_generation
                            .is_none_or(|generation| descriptor.generation >= generation)
                    {
                        retained_key_ids.insert(descriptor.key_id);
                    }
                }
                SecretMasterKeySyncRecord::Grant(grant) => {
                    let descriptor = &grant.descriptor;
                    let current_generation = current_generation_by_scope
                        .get(&descriptor.scope_view)
                        .copied();
                    if scope_can_still_be_used(descriptor.scope_view)
                        && current_generation
                            .is_none_or(|generation| descriptor.generation >= generation)
                    {
                        retained_key_ids.insert(descriptor.key_id);
                    }
                }
                SecretMasterKeySyncRecord::Current(current)
                    if scope_can_still_be_used(current.scope_view) =>
                {
                    retained_key_ids.insert(current.key_id);
                }
                SecretMasterKeySyncRecord::Current(_) => {}
            }
        }
    }

    let mut prune_rows = Vec::new();
    for (row_id, snapshot) in rows {
        let mut has_prunable_record = false;
        let mut has_retained_record = false;
        for record in snapshot.as_slice() {
            match record {
                SecretMasterKeySyncRecord::Descriptor(descriptor) => {
                    if retained_key_ids.contains(&descriptor.key_id) {
                        has_retained_record = true;
                    } else {
                        has_prunable_record = true;
                    }
                }
                SecretMasterKeySyncRecord::Grant(grant) => {
                    if retained_key_ids.contains(&grant.descriptor.key_id) {
                        has_retained_record = true;
                    } else {
                        has_prunable_record = true;
                    }
                }
                SecretMasterKeySyncRecord::Current(current) => {
                    if scope_can_still_be_used(current.scope_view) {
                        has_retained_record = true;
                    } else {
                        has_prunable_record = true;
                    }
                }
            }
        }

        if has_prunable_record && !has_retained_record {
            prune_rows.push(row_id);
        }
    }

    let mut pruned = 0usize;
    for row_id in prune_rows {
        secret_master_keys.remove(&row_id).await?;
        pruned = pruned.saturating_add(1);
    }
    Ok(pruned)
}

/// Computes a small startup jitter so nodes do not sweep at exactly the same instant.
fn initial_jitter(interval: Duration) -> Duration {
    let interval_ms = interval.as_millis().min(u128::from(u64::MAX)) as u64;
    if interval_ms <= 1 {
        return Duration::ZERO;
    }
    Duration::from_millis(now_unix_ms() % interval_ms)
}

/// Returns the current local wall-clock time as Unix milliseconds.
fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis().min(u128::from(u64::MAX)) as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::{ClusterId, ClusterViewId};
    use crate::secrets::master_key::envelope::{
        MasterKeyDescriptor, MasterKeyPlaintext, MasterKeyTransfer,
    };
    use crate::secrets::types::{SecretCiphertext, SecretMetadata, SecretValue, SecretVersion};
    use crate::store::replicated::cluster_views::ClusterViewStore;
    use crate::store::replicated::secret_key_sync::{
        current_from_descriptor, current_row_id, descriptor_row_id, grant_row_id,
        open_secret_master_key_store, upsert_record,
    };
    use crate::store::replicated::secrets::open_secret_store;
    use mantissa_net::noise::NoiseKeys;
    use mantissa_store::uuid_key::UuidKey;
    use std::sync::Arc;

    const TEST_PEERS_ROOT_DIGEST: [u8; 16] = [6; 16];

    /// Record the actual catalog root so master key collection can proceed
    /// only after the peer has observed the same snapshot publications.
    async fn record_catalog_barrier(
        progress: &SyncGcProgress,
        catalog: &RegistryCatalog,
        peer: uuid::Uuid,
        view: ClusterViewId,
    ) {
        let root = catalog
            .sync_entry(view)
            .expect("catalog in the active view")
            .store
            .root_digest_at_version(1)
            .await
            .expect("registry root");

        progress.record_equal_root(peer, Domain::RegistryCatalog, view, 1, root, 10);
    }

    /// Records the synthetic converged peer-membership root used by semantic GC fixtures.
    fn record_peer_barrier(
        progress: &SyncGcProgress,
        peers: &[uuid::Uuid],
        cluster_view: ClusterViewId,
    ) {
        for peer in peers {
            progress.record_equal_root(
                *peer,
                Domain::Peers,
                cluster_view,
                1,
                TEST_PEERS_ROOT_DIGEST,
                10,
            );
        }
    }

    /// Builds deterministic descriptor metadata for semantic master-key GC tests.
    fn descriptor(
        key_id: uuid::Uuid,
        generation: u64,
        scope_view: ClusterViewId,
    ) -> MasterKeyDescriptor {
        MasterKeyDescriptor {
            key_id,
            generation,
            scope_view,
            origin_view: scope_view,
            created_by_node_id: uuid::Uuid::from_u128(10),
            created_by_operation_id: None,
            parent_key_ids: Vec::new(),
            created_at_unix_secs: generation,
        }
    }

    /// Builds one replicated secret value referencing the provided master key.
    fn secret_value(name: &str, key_id: uuid::Uuid, generation: u64) -> SecretValue {
        let ciphertext = SecretCiphertext {
            master_key_id: key_id,
            master_key_generation: generation,
            nonce: [1; 12],
            ciphertext: vec![2, 3, 4],
        };
        let version = SecretVersion::new(
            uuid::Uuid::from_u128(50),
            ciphertext,
            "now",
            None,
            key_id,
            generation,
        );
        SecretValue::new(name, SecretMetadata::default(), "now", version)
    }

    #[test]
    fn semantic_master_key_gc_owner_is_order_independent() {
        let local = uuid::Uuid::from_u128(1);
        let peer_a = uuid::Uuid::from_u128(2);
        let peer_b = uuid::Uuid::from_u128(3);

        let first = select_secret_master_key_gc_owner(local, &[peer_a, peer_b]);
        let second = select_secret_master_key_gc_owner(local, &[peer_b, peer_a]);

        assert_eq!(first, second);
        assert!(matches!(first, Some(owner) if [local, peer_a, peer_b].contains(&owner)));
    }

    #[test]
    fn semantic_master_key_gc_owner_moves_when_owner_is_not_active() {
        let nodes = [
            uuid::Uuid::from_u128(1),
            uuid::Uuid::from_u128(2),
            uuid::Uuid::from_u128(3),
        ];
        let owner =
            select_secret_master_key_gc_owner(nodes[0], &nodes[1..]).expect("owner selected");
        let remaining = nodes
            .into_iter()
            .filter(|node_id| *node_id != owner)
            .collect::<Vec<_>>();

        let next = select_secret_master_key_gc_owner(remaining[0], &remaining[1..])
            .expect("replacement owner selected");

        assert_ne!(next, owner);
        assert!(remaining.contains(&next));
    }

    /// Semantic master-key GC must not guess that an unknown non-active scope is obsolete.
    #[tokio::test]
    async fn semantic_master_key_gc_requires_view_retirement() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(
            mantissa_store::database::Database::create(dir.path().join("gc.redb")).expect("db"),
        );
        let actor = uuid::Uuid::from_u128(1);
        let peer = uuid::Uuid::from_u128(2);
        let secrets = open_secret_store(db.clone(), actor).expect("secret store");
        let cluster_views = ClusterViewStore::new(db.clone(), actor).expect("cluster-view store");
        let master_keys =
            open_secret_master_key_store(db.clone(), actor).expect("master-key store");
        let progress = SyncGcProgress::new();
        let retired_scope_observed_at = Mutex::new(HashMap::new());
        let source_view = ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(100)), 2);
        let destination_view =
            ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(200)), 2);
        let source = descriptor(uuid::Uuid::from_u128(1_000), 2, source_view);
        let destination = descriptor(uuid::Uuid::from_u128(2_000), 2, destination_view);

        let catalog = RegistryCatalog::new(
            &db,
            ClusterViewState::new(source_view),
            actor,
            Default::default(),
        )
        .expect("registry catalog");
        record_peer_barrier(&progress, &[peer], source_view);
        record_catalog_barrier(&progress, &catalog, peer, source_view).await;

        for record in [
            SecretMasterKeySyncRecord::Descriptor(source.clone()),
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&source)),
            SecretMasterKeySyncRecord::Descriptor(destination.clone()),
            grant_record(&destination),
        ] {
            upsert_record(&master_keys, record)
                .await
                .expect("upsert master-key row");
        }
        let secrets_root = secrets
            .root_digest_at_version(1)
            .await
            .expect("secrets root");
        progress.record_equal_root(peer, Domain::Secrets, source_view, 1, secrets_root, 10);
        let master_keys_root = master_keys
            .root_digest_at_version(1)
            .await
            .expect("master-key root");
        progress.record_equal_root(
            peer,
            Domain::SecretMasterKeys,
            source_view,
            1,
            master_keys_root,
            10,
        );
        let cluster_views_root = cluster_views
            .root_digest_at_version(1)
            .await
            .expect("cluster-view root");
        progress.record_equal_root(
            peer,
            Domain::ClusterViews,
            source_view,
            1,
            cluster_views_root,
            10,
        );

        let pruned = prune_unreferenced_secret_master_key_rows(
            &secrets,
            &master_keys,
            SecretMasterKeyGcContext {
                progress: &progress,
                catalog: &catalog,
                active_view_remote_peers: &[peer],
                cluster_wide_remote_peers: &[peer],
                cluster_view: source_view,
                root_schema_version: 1,
                now_unix_ms: 20,
                peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                cluster_view_store: &cluster_views,
                retired_scope_observed_at: &retired_scope_observed_at,
                retired_scope_retention_ms: 0,
            },
        )
        .await
        .expect("retain rows from unknown scope");
        assert_eq!(pruned, 0);
        for row_id in [
            descriptor_row_id(destination.key_id),
            grant_row_id(destination.key_id, uuid::Uuid::from_u128(21)),
        ] {
            let row_id = UuidKey::from(row_id);
            assert!(
                master_keys
                    .get_snapshot(&row_id)
                    .expect("protected destination row snapshot")
                    .is_some()
            );
            assert!(
                !master_keys
                    .has_tombstone(&row_id)
                    .expect("protected destination row tombstone")
            );
        }

        upsert_record(
            &master_keys,
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&destination)),
        )
        .await
        .expect("publish destination current after its key rows");
        let complete_destination_root = master_keys
            .root_digest_at_version(1)
            .await
            .expect("complete destination root");
        progress.record_equal_root(
            peer,
            Domain::SecretMasterKeys,
            source_view,
            1,
            complete_destination_root,
            15,
        );
        let pruned = prune_unreferenced_secret_master_key_rows(
            &secrets,
            &master_keys,
            SecretMasterKeyGcContext {
                progress: &progress,
                catalog: &catalog,
                active_view_remote_peers: &[peer],
                cluster_wide_remote_peers: &[peer],
                cluster_view: source_view,
                root_schema_version: 1,
                now_unix_ms: 20,
                peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                cluster_view_store: &cluster_views,
                retired_scope_observed_at: &retired_scope_observed_at,
                retired_scope_retention_ms: 0,
            },
        )
        .await
        .expect("retain completed unknown destination scope");
        assert_eq!(pruned, 0);

        cluster_views
            .retire_view(destination_view)
            .await
            .expect("retire destination view");
        let retired_cluster_views_root = cluster_views
            .root_digest_at_version(1)
            .await
            .expect("retired cluster-view root");
        progress.record_equal_root(
            peer,
            Domain::ClusterViews,
            source_view,
            1,
            retired_cluster_views_root,
            20,
        );
        let retired_root = master_keys
            .root_digest_at_version(1)
            .await
            .expect("retired master-key root");
        progress.record_equal_root(
            peer,
            Domain::SecretMasterKeys,
            source_view,
            1,
            retired_root,
            20,
        );

        let pruned = prune_unreferenced_secret_master_key_rows(
            &secrets,
            &master_keys,
            SecretMasterKeyGcContext {
                progress: &progress,
                catalog: &catalog,
                active_view_remote_peers: &[peer],
                cluster_wide_remote_peers: &[peer],
                cluster_view: source_view,
                root_schema_version: 1,
                now_unix_ms: 20,
                peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                cluster_view_store: &cluster_views,
                retired_scope_observed_at: &retired_scope_observed_at,
                retired_scope_retention_ms: 100,
            },
        )
        .await
        .expect("retain during retirement observation window");
        assert_eq!(pruned, 0);

        let pruned = prune_unreferenced_secret_master_key_rows(
            &secrets,
            &master_keys,
            SecretMasterKeyGcContext {
                progress: &progress,
                catalog: &catalog,
                active_view_remote_peers: &[peer],
                cluster_wide_remote_peers: &[peer],
                cluster_view: source_view,
                root_schema_version: 1,
                now_unix_ms: 120,
                peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                cluster_view_store: &cluster_views,
                retired_scope_observed_at: &retired_scope_observed_at,
                retired_scope_retention_ms: 100,
            },
        )
        .await
        .expect("prune after durable view retirement retention");
        assert_eq!(pruned, 3);
        assert!(
            cluster_views
                .view_is_retired(destination_view)
                .expect("read destination retirement"),
            "view retirement must remain as durable deletion permission"
        );
        for row_id in [
            descriptor_row_id(source.key_id),
            current_row_id(source_view),
        ] {
            assert!(
                master_keys
                    .get_snapshot(&UuidKey::from(row_id))
                    .expect("active source row snapshot")
                    .is_some(),
                "active scope must remain usable even when its retirement is visible"
            );
        }
    }

    /// Builds one encrypted grant row for the provided master-key descriptor.
    fn grant_record(descriptor: &MasterKeyDescriptor) -> SecretMasterKeySyncRecord {
        let sender_id = uuid::Uuid::from_u128(20);
        let recipient_id = uuid::Uuid::from_u128(21);
        let sender = NoiseKeys::from_private_bytes([7; 32]);
        let recipient = NoiseKeys::from_private_bytes([8; 32]);
        let plaintext = MasterKeyPlaintext::new([9; 32]);
        SecretMasterKeySyncRecord::Grant(
            MasterKeyTransfer::encrypt(
                descriptor.clone(),
                &plaintext,
                sender_id,
                &sender,
                recipient_id,
                recipient.public_bytes(),
            )
            .expect("encrypt test master-key grant"),
        )
    }

    #[tokio::test]
    async fn semantic_master_key_gc_prunes_only_converged_unreferenced_rows() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(
            mantissa_store::database::Database::create(dir.path().join("gc.redb")).expect("db"),
        );
        let actor = uuid::Uuid::from_u128(1);
        let peer = uuid::Uuid::from_u128(2);
        let cross_view_peer = uuid::Uuid::from_u128(3);
        let secrets = open_secret_store(db.clone(), actor).expect("secret store");
        let cluster_views = ClusterViewStore::new(db.clone(), actor).expect("cluster-view store");
        let master_keys =
            open_secret_master_key_store(db.clone(), actor).expect("secret master-key store");
        let progress = SyncGcProgress::new();
        let retired_scope_observed_at = Mutex::new(HashMap::new());
        let active_view = ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(100)), 3);
        let referenced_view =
            ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(101)), 2);
        let unreferenced_view =
            ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(102)), 2);

        let active_key = uuid::Uuid::from_u128(1_000);
        let referenced_key = uuid::Uuid::from_u128(1_001);
        let unreferenced_key = uuid::Uuid::from_u128(1_002);
        let mut active = descriptor(active_key, 3, active_view);
        let referenced = descriptor(referenced_key, 2, referenced_view);
        let unreferenced = descriptor(unreferenced_key, 2, unreferenced_view);

        let catalog = RegistryCatalog::new(
            &db,
            ClusterViewState::new(active_view),
            actor,
            Default::default(),
        )
        .expect("registry catalog");

        let snapshot_key = uuid::Uuid::from_u128(1_003);
        let snapshot = descriptor(snapshot_key, 1, unreferenced_view);
        let digest = mantissa_registry::Digest::of(b"saved disk");
        catalog
            .stage_publication(
                active_view,
                "snapshots/setup",
                Some("v1"),
                digest,
                Some(snapshot_key),
            )
            .await
            .expect("publish snapshot with an older key");
        record_peer_barrier(&progress, &[peer, cross_view_peer], active_view);
        record_catalog_barrier(&progress, &catalog, peer, active_view).await;

        // Parent ids prove key lineage but do not make replicated parent key material live. Once
        // the child is current and no secret references its retired parent, GC may remove it.
        active.parent_key_ids = vec![unreferenced_key];

        for record in [
            SecretMasterKeySyncRecord::Descriptor(active.clone()),
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&active)),
            SecretMasterKeySyncRecord::Descriptor(referenced.clone()),
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&referenced)),
            SecretMasterKeySyncRecord::Descriptor(unreferenced.clone()),
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&unreferenced)),
            grant_record(&unreferenced),
            SecretMasterKeySyncRecord::Descriptor(snapshot.clone()),
            grant_record(&snapshot),
        ] {
            upsert_record(&master_keys, record)
                .await
                .expect("upsert master-key row");
        }
        cluster_views
            .retire_view(referenced_view)
            .await
            .expect("retire referenced view");
        cluster_views
            .retire_view(unreferenced_view)
            .await
            .expect("retire unreferenced view");

        let secret = secret_value("referenced-key-secret", referenced_key, 2);
        secrets
            .upsert(&UuidKey::from(secret.id), secret)
            .await
            .expect("upsert secret");

        let secrets_root_digest = secrets
            .root_digest_at_version(1)
            .await
            .expect("secret root digest");
        progress.record_equal_root(
            peer,
            Domain::Secrets,
            active_view,
            1,
            secrets_root_digest,
            10,
        );
        let cluster_views_root_digest = cluster_views
            .root_digest_at_version(1)
            .await
            .expect("cluster-view root digest");
        progress.record_equal_root(
            peer,
            Domain::ClusterViews,
            active_view,
            1,
            cluster_views_root_digest,
            10,
        );
        let collect = async |peers: &[uuid::Uuid]| {
            prune_unreferenced_secret_master_key_rows(
                &secrets,
                &master_keys,
                SecretMasterKeyGcContext {
                    progress: &progress,
                    catalog: &catalog,
                    active_view_remote_peers: &[peer],
                    cluster_wide_remote_peers: peers,
                    cluster_view: active_view,
                    root_schema_version: 1,
                    now_unix_ms: 20,
                    peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                    cluster_view_store: &cluster_views,
                    retired_scope_observed_at: &retired_scope_observed_at,
                    retired_scope_retention_ms: 0,
                },
            )
            .await
            .expect("collect unused master keys")
        };
        assert_eq!(collect(&[peer]).await, 0, "missing master key root");

        let master_keys_root_digest = master_keys
            .root_digest_at_version(1)
            .await
            .expect("master-key root digest");
        progress.record_equal_root(
            peer,
            Domain::SecretMasterKeys,
            active_view,
            1,
            master_keys_root_digest,
            10,
        );

        let peers = [peer, cross_view_peer];
        assert_eq!(collect(&peers).await, 0, "missing cross-view roots");

        progress.record_equal_root(
            cross_view_peer,
            Domain::SecretMasterKeys,
            active_view,
            1,
            master_keys_root_digest,
            10,
        );
        progress.record_equal_root(
            cross_view_peer,
            Domain::ClusterViews,
            active_view,
            1,
            cluster_views_root_digest,
            10,
        );

        // The observed registry root predates retirement. Collection must
        // wait for the new root and still retain the retiring snapshot's key.
        catalog
            .retire(active_view, "snapshots/setup", digest, Some(snapshot_key))
            .await
            .expect("retire snapshot");
        assert_eq!(collect(&peers).await, 0, "stale registry root");

        record_catalog_barrier(&progress, &catalog, peer, active_view).await;
        let pruned = collect(&peers).await;
        assert_eq!(pruned, 4);

        for id in [
            descriptor_row_id(snapshot_key),
            grant_row_id(snapshot_key, uuid::Uuid::from_u128(21)),
        ] {
            assert!(
                master_keys
                    .get_snapshot(&UuidKey::from(id))
                    .expect("snapshot key row")
                    .is_some(),
                "collected a key still needed by a published snapshot"
            );
        }

        assert!(
            master_keys
                .has_tombstone(&UuidKey::from(descriptor_row_id(unreferenced_key)))
                .expect("unreferenced descriptor tombstone")
        );
        assert!(
            master_keys
                .has_tombstone(&UuidKey::from(current_row_id(referenced_view)))
                .expect("referenced stale current tombstone")
        );
        assert!(
            master_keys
                .has_tombstone(&UuidKey::from(current_row_id(unreferenced_view)))
                .expect("unreferenced current tombstone")
        );
        assert!(
            master_keys
                .has_tombstone(&UuidKey::from(grant_row_id(
                    unreferenced_key,
                    uuid::Uuid::from_u128(21),
                )))
                .expect("unreferenced grant tombstone")
        );
        assert!(
            master_keys
                .get_snapshot(&UuidKey::from(descriptor_row_id(active_key)))
                .expect("active descriptor snapshot")
                .is_some()
        );
        assert!(
            master_keys
                .get_snapshot(&UuidKey::from(descriptor_row_id(referenced_key)))
                .expect("referenced descriptor snapshot")
                .is_some()
        );
        assert!(
            master_keys
                .get_snapshot(&UuidKey::from(current_row_id(active_view)))
                .expect("active current snapshot")
                .is_some()
        );
    }

    #[tokio::test]
    async fn semantic_master_key_gc_rejects_stale_master_key_root_barrier() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db = Arc::new(
            mantissa_store::database::Database::create(dir.path().join("gc.redb")).expect("db"),
        );
        let actor = uuid::Uuid::from_u128(1);
        let peer = uuid::Uuid::from_u128(2);
        let secrets = open_secret_store(db.clone(), actor).expect("secret store");
        let cluster_views = ClusterViewStore::new(db.clone(), actor).expect("cluster-view store");
        let master_keys =
            open_secret_master_key_store(db.clone(), actor).expect("secret master-key store");
        let progress = SyncGcProgress::new();
        let retired_scope_observed_at = Mutex::new(HashMap::new());
        let active_view = ClusterViewId::new(ClusterId::from_uuid(uuid::Uuid::from_u128(100)), 3);

        let active_key = uuid::Uuid::from_u128(2_000);
        let stale_key = uuid::Uuid::from_u128(2_001);
        let active = descriptor(active_key, 3, active_view);

        let catalog = RegistryCatalog::new(
            &db,
            ClusterViewState::new(active_view),
            actor,
            Default::default(),
        )
        .expect("registry catalog");
        record_peer_barrier(&progress, &[peer], active_view);
        record_catalog_barrier(&progress, &catalog, peer, active_view).await;

        for record in [
            SecretMasterKeySyncRecord::Descriptor(active.clone()),
            SecretMasterKeySyncRecord::Current(current_from_descriptor(&active)),
        ] {
            upsert_record(&master_keys, record)
                .await
                .expect("upsert active master-key row");
        }

        let secrets_root_digest = secrets
            .root_digest_at_version(1)
            .await
            .expect("secret root digest");
        let stale_master_keys_root_digest = master_keys
            .root_digest_at_version(1)
            .await
            .expect("stale master-key root digest");
        progress.record_equal_root(
            peer,
            Domain::Secrets,
            active_view,
            1,
            secrets_root_digest,
            10,
        );
        progress.record_equal_root(
            peer,
            Domain::SecretMasterKeys,
            active_view,
            1,
            stale_master_keys_root_digest,
            10,
        );
        let cluster_views_root_digest = cluster_views
            .root_digest_at_version(1)
            .await
            .expect("cluster-view root digest");
        progress.record_equal_root(
            peer,
            Domain::ClusterViews,
            active_view,
            1,
            cluster_views_root_digest,
            10,
        );

        let stale = descriptor(stale_key, 2, active_view);
        upsert_record(
            &master_keys,
            SecretMasterKeySyncRecord::Descriptor(stale.clone()),
        )
        .await
        .expect("upsert stale unreferenced descriptor after barrier");

        let pruned = prune_unreferenced_secret_master_key_rows(
            &secrets,
            &master_keys,
            SecretMasterKeyGcContext {
                progress: &progress,
                catalog: &catalog,
                active_view_remote_peers: &[peer],
                cluster_wide_remote_peers: &[peer],
                cluster_view: active_view,
                root_schema_version: 1,
                now_unix_ms: 20,
                peers_root_digest: TEST_PEERS_ROOT_DIGEST,
                cluster_view_store: &cluster_views,
                retired_scope_observed_at: &retired_scope_observed_at,
                retired_scope_retention_ms: 0,
            },
        )
        .await
        .expect("semantic master-key prune with stale barrier");

        assert_eq!(pruned, 0);
        assert!(
            master_keys
                .get_snapshot(&UuidKey::from(descriptor_row_id(stale_key)))
                .expect("stale descriptor snapshot")
                .is_some(),
            "stale root equality must not authorize pruning rows added after that equality"
        );
    }
}
