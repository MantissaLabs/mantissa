use crate::cluster::operations::{
    ClusterOperationKind, ClusterOperationRecord, ClusterOperationStage, ClusterOperationStageRank,
    MergeServicePolicy, SplitNetworkPolicy, SplitServicePolicy,
};
use crate::cluster::transition::ClusterTransition;
use crate::cluster::{ClusterId, ClusterViewId};
use crate::secrets::master_key::reconciler::SecretMasterKeyReconciler;
use crate::services::ServiceReconcileTrigger;
use crate::store::replicated::cluster_views::{ClusterNameRecord, ClusterNodeCountRecord};
use crate::topology::cluster_operations::{
    CLUSTER_OPERATION_FINALIZED_RETENTION_COUNT, COMMIT_PRECONDITION_FAILURE_PREFIX,
    membership::projected_view_members,
};
use crate::topology::peer_cache::PeerSnapshot;
use crate::topology::runtime::ClusterOperationReconcileFingerprint;
use crate::topology::{Topology, TopologyEvent};
use mantissa_protocol::server::cluster_session;
use mantissa_protocol::sync::Domain;
use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, warn};
use uuid::Uuid;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ClusterOperationDependencyState {
    Ready,
    Waiting,
    Blocked(Uuid),
    Cycle,
}

/// Minimum interval between terminal operation-history GC checks on an unchanged ledger.
const CLUSTER_OPERATION_GC_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// Requests local service reconciliation after a completed rebalance merge.
fn request_post_merge_service_reconcile(
    transition: &ClusterTransition,
    trigger: &ServiceReconcileTrigger,
) -> bool {
    if !transition.is_merge() || transition.merge_service_policy != MergeServicePolicy::Rebalance {
        return false;
    }

    trigger.request_reconcile();
    true
}

impl Topology {
    /// Applies one conflict-resolved cluster lineage name update into durable cluster-view storage.
    pub(in crate::topology) async fn upsert_cluster_name_record(
        &self,
        cluster_id: ClusterId,
        record: &ClusterNameRecord,
    ) -> Result<bool, capnp::Error> {
        self.stores
            .cluster_view_store
            .upsert_cluster_name(cluster_id, record)
            .await
            .map_err(|err| capnp::Error::failed(err.to_string()))
    }

    /// Applies one conflict-resolved cluster lineage node-count update into durable cluster-view storage.
    pub(in crate::topology) async fn upsert_cluster_node_count_record(
        &self,
        cluster_id: ClusterId,
        record: &ClusterNodeCountRecord,
    ) -> Result<bool, capnp::Error> {
        self.stores
            .cluster_view_store
            .upsert_cluster_node_count(cluster_id, record)
            .await
            .map_err(|err| capnp::Error::failed(err.to_string()))
    }

    /// Returns the immutable timestamp used by cluster-name hints from one operation.
    ///
    /// Operation stage updates must not make an unchanged target name newer than a user rename.
    fn operation_cluster_name_timestamp(operation: &ClusterOperationRecord) -> u64 {
        operation.created_at_unix_ms
    }

    /// Counts projected view members that still have an active replicated membership row.
    fn projected_active_member_count(
        &self,
        projected_members: &HashSet<Uuid>,
        snapshot: &PeerSnapshot,
    ) -> u32 {
        let mut active_members = snapshot
            .entries
            .iter()
            .map(|entry| entry.peer_id)
            .collect::<HashSet<_>>();
        active_members.insert(self.local.node.id);
        let count = projected_members
            .intersection(&active_members)
            .count()
            .min(u32::MAX as usize);
        count as u32
    }

    /// Counts local view membership without issuing peer RPCs.
    fn local_view_member_count_from_snapshot(
        &self,
        snapshot: &PeerSnapshot,
        out_of_view_node_ids: &HashSet<Uuid>,
        force_applied_operation: Option<Uuid>,
    ) -> Result<u32, capnp::Error> {
        let operations = self.load_cluster_operations()?;
        if let Some(projected_members) = projected_view_members(
            &operations,
            self.active_cluster_view(),
            force_applied_operation,
        ) {
            return Ok(self.projected_active_member_count(&projected_members, snapshot));
        }

        Ok(self.local_active_peer_row_member_count_from_snapshot(snapshot, out_of_view_node_ids))
    }

    /// Publishes the local active cluster's current member count into replicated metadata.
    pub(crate) async fn publish_local_cluster_node_count(&self) -> Result<bool, capnp::Error> {
        self.publish_local_cluster_node_count_with_operation(None)
            .await
    }

    /// Publishes node count while treating one in-flight transition as locally applied.
    async fn publish_local_cluster_node_count_with_operation(
        &self,
        applied_operation: Option<Uuid>,
    ) -> Result<bool, capnp::Error> {
        if !self.local_allows_outbound_cluster_traffic() {
            return Ok(false);
        }

        let local_view = self.active_cluster_view();
        let snapshot = self.peer_snapshot_or_error().await?;
        let out_of_view_node_ids = self.out_of_view_node_ids();
        let node_count = self.local_view_member_count_from_snapshot(
            &snapshot,
            &out_of_view_node_ids,
            applied_operation,
        )?;
        let current = self
            .stores
            .cluster_view_store
            .winning_cluster_node_count_for(local_view.cluster_id)
            .map_err(|err| capnp::Error::failed(err.to_string()))?;
        debug!(
            target: "cluster_view",
            local_view = %local_view,
            node_count,
            peer_generation = snapshot.generation,
            current = ?current,
            "publishing local cluster node count"
        );
        if let Some(current) = current.as_ref()
            && current.source_view == local_view
            && current.node_count == node_count
        {
            debug!(
                target: "cluster_view",
                local_view = %local_view,
                node_count,
                peer_generation = snapshot.generation,
                "local cluster node count already current"
            );
            return Ok(false);
        }

        let updated_at_unix_ms = ClusterNodeCountRecord::next_publish_timestamp_after(
            current.as_ref(),
            local_view,
            Self::now_unix_ms(),
        );
        let record = ClusterNodeCountRecord {
            node_count,
            source_view: local_view,
            updated_at_unix_ms,
            actor_node_id: self.local.node.id,
            membership_generation: snapshot.generation,
        };
        let changed = self
            .upsert_cluster_node_count_record(local_view.cluster_id, &record)
            .await?;
        debug!(
            target: "cluster_view",
            local_view = %local_view,
            node_count,
            changed,
            record = ?record,
            "published local cluster node count"
        );
        Ok(changed)
    }

    /// Loads the current peer snapshot or converts the storage failure into an RPC error.
    async fn peer_snapshot_or_error(&self) -> Result<PeerSnapshot, capnp::Error> {
        self.peer_snapshot()
            .await
            .ok_or_else(|| capnp::Error::failed("failed to load peer snapshot".to_string()))
    }

    /// Persists split target names carried by one operation record so cluster lineage labels survive restarts.
    async fn persist_operation_cluster_name_hints(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<(), capnp::Error> {
        if operation.target_cluster_names.len() != operation.target_views.len() {
            return Ok(());
        }

        let updated_at_unix_ms = Self::operation_cluster_name_timestamp(operation);

        for (target_view, target_name) in operation
            .target_views
            .iter()
            .zip(operation.target_cluster_names.iter())
        {
            let name = target_name.trim();
            if name.is_empty() {
                continue;
            }

            let record = ClusterNameRecord {
                name: name.to_string(),
                updated_at_unix_ms,
                actor_node_id: operation.id,
            };
            let _ = self
                .upsert_cluster_name_record(target_view.cluster_id, &record)
                .await?;
        }

        Ok(())
    }

    /// Restores missing cluster lineage names from durable operation history during startup and upgrades.
    pub(crate) async fn restore_cluster_names_from_operations(
        &self,
    ) -> Result<usize, capnp::Error> {
        let operations = self.load_cluster_operations()?;
        let mut restored = 0usize;
        for operation in operations {
            if operation.dry_run {
                continue;
            }
            if operation.target_cluster_names.len() != operation.target_views.len() {
                continue;
            }

            let updated_at_unix_ms = Self::operation_cluster_name_timestamp(&operation);
            for (target_view, target_name) in operation
                .target_views
                .iter()
                .zip(operation.target_cluster_names.iter())
            {
                let name = target_name.trim();
                if name.is_empty() {
                    continue;
                }

                let record = ClusterNameRecord {
                    name: name.to_string(),
                    updated_at_unix_ms,
                    actor_node_id: operation.id,
                };
                if self
                    .upsert_cluster_name_record(target_view.cluster_id, &record)
                    .await?
                {
                    restored = restored.saturating_add(1);
                }
            }
        }
        Ok(restored)
    }

    /// Maps operation stage values into a monotonic ordering used for conflict resolution.
    pub(in crate::topology) fn stage_rank(
        stage: ClusterOperationStage,
    ) -> ClusterOperationStageRank {
        stage.rank()
    }

    /// Returns the current UNIX timestamp in milliseconds for durable operation metadata updates.
    pub(in crate::topology) fn now_unix_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or_default()
    }

    /// Reads the cluster view currently bound to a session for assignment introspection.
    pub(in crate::topology) async fn session_cluster_view(
        session: &cluster_session::Client,
    ) -> Result<ClusterViewId, capnp::Error> {
        let request = session.get_cluster_view_request();
        let response = request.send().promise.await?;
        ClusterViewId::from_capnp(response.get()?.get_view()?).map_err(capnp::Error::failed)
    }

    /// Resolves the best-known cluster view for one peer session, if available.
    pub(in crate::topology) async fn best_known_peer_view(
        &self,
        peer_id: Uuid,
    ) -> Option<ClusterViewId> {
        if peer_id == self.local.node.id {
            return Some(self.active_cluster_view());
        }

        // Keep list/split introspection side-effect free: do not force session bootstrap
        // from read-only view probes.
        let session = self.deps.registry.cached_session_for(peer_id).await?;
        Self::session_cluster_view(&session).await.ok()
    }

    /// Counts active replicated peer rows inside the locally installed view scope.
    ///
    /// Split and merge transitions install sibling nodes atomically with the active view. That
    /// durable membership is authoritative here; publishing metadata must never turn into an
    /// all-node RPC health check.
    pub(in crate::topology) async fn local_cluster_view_member_count(
        &self,
    ) -> Result<u32, capnp::Error> {
        let snapshot = self.peer_snapshot_or_error().await?;
        let out_of_view_node_ids = self.out_of_view_node_ids();
        self.local_view_member_count_from_snapshot(&snapshot, &out_of_view_node_ids, None)
    }

    /// Counts active peer snapshot rows without opening peer sessions.
    fn local_active_peer_row_member_count_from_snapshot(
        &self,
        snapshot: &PeerSnapshot,
        out_of_view_node_ids: &HashSet<Uuid>,
    ) -> u32 {
        let mut count = 1u32;
        for entry in snapshot.entries.iter() {
            let peer_id = entry.peer_id;
            if peer_id == self.local.node.id {
                continue;
            }
            if out_of_view_node_ids.contains(&peer_id) {
                continue;
            }
            count = count.saturating_add(1);
        }

        count
    }

    /// Decodes one raw Cap'n Proto cluster lineage identifier into internal `ClusterId` bytes.
    pub(in crate::topology) fn cluster_id_from_capnp(
        reader: mantissa_protocol::topology::cluster_id::Reader<'_>,
    ) -> Result<ClusterId, capnp::Error> {
        let value = reader.get_value()?;
        if value.len() != 16 {
            return Err(capnp::Error::failed(format!(
                "cluster id must be exactly 16 bytes, got {}",
                value.len()
            )));
        }

        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(value);
        Ok(ClusterId::from_bytes(bytes))
    }

    /// Applies one local cluster lineage name update with deterministic last-writer conflict resolution.
    pub(in crate::topology) async fn apply_cluster_name_update(
        &self,
        cluster_id: ClusterId,
        name: &str,
        updated_at_unix_ms: u64,
        actor_node_id: Uuid,
    ) -> Result<bool, capnp::Error> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(capnp::Error::failed(
                "cluster name must not be empty".to_string(),
            ));
        }

        let record = ClusterNameRecord {
            name: trimmed.to_string(),
            updated_at_unix_ms,
            actor_node_id,
        };
        self.upsert_cluster_name_record(cluster_id, &record).await
    }

    /// Returns the local active views from which this split/merge transition may be applied.
    fn allowed_active_views_for_cluster_transition(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<Vec<ClusterViewId>, capnp::Error> {
        let source_view = operation.source_views.first().copied().ok_or_else(|| {
            capnp::Error::failed(format!("operation {} missing source view", operation.id))
        })?;
        let mut allowed_views = vec![source_view];
        if operation.kind == ClusterOperationKind::Merge {
            for target in operation.target_views.iter().copied() {
                if !allowed_views.contains(&target) {
                    allowed_views.push(target);
                }
            }
        } else if let Some(target) = self.recoverable_split_target(operation)?
            && !allowed_views.contains(&target)
        {
            // This target is valid only for recovery after the local active-view transaction
            // committed but the operation stage update had not yet reached durable storage.
            allowed_views.push(target);
        }
        Ok(allowed_views)
    }

    /// Returns the local split target only when this operation installed the active view.
    ///
    /// Different split operations can assign the same deterministic target. The durable operation
    /// marker distinguishes a real interrupted commit from an unrelated operation on that target.
    pub(in crate::topology) fn recoverable_split_target(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<Option<ClusterViewId>, capnp::Error> {
        let Some(target) = self.target_view_if_local_participant(operation)? else {
            return Ok(None);
        };
        let installed = self
            .stores
            .cluster_view_store
            .active_view_was_installed_by(operation.id, target)
            .map_err(|error| capnp::Error::failed(error.to_string()))?;
        Ok(installed.then_some(target))
    }

    /// Ensures the current node may apply this split/merge transition from its active view.
    fn ensure_cluster_transition_can_apply(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<(), capnp::Error> {
        let active_view = self.active_cluster_view();
        let allowed_views = self.allowed_active_views_for_cluster_transition(operation)?;
        if allowed_views.contains(&active_view) {
            return self.ensure_operation_views_not_retired(operation);
        }

        let allowed_render = allowed_views
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        Err(capnp::Error::failed(format!(
            "{COMMIT_PRECONDITION_FAILURE_PREFIX}: operation={} kind={:?} active_view={} allowed_views=[{}]",
            operation.id, operation.kind, active_view, allowed_render
        )))
    }

    /// Rejects operations whose source or destination views were already retired by another merge.
    fn ensure_operation_views_not_retired(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<(), capnp::Error> {
        if let Some(view) = self.operation_view_retired_by_prior_merge(operation)? {
            return Err(capnp::Error::failed(format!(
                "{COMMIT_PRECONDITION_FAILURE_PREFIX}: operation={} kind={:?} view={} already retired",
                operation.id, operation.kind, view
            )));
        }
        Ok(())
    }

    /// Returns the operation view already retired by an earlier merge, if any.
    fn operation_view_retired_by_prior_merge(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<Option<ClusterViewId>, capnp::Error> {
        let retired = self.retired_views_before(operation)?;
        let mut checked_views = operation.source_views.clone();
        if operation.kind == ClusterOperationKind::Merge {
            checked_views.extend(operation.target_views.iter().copied());
        }
        Ok(checked_views
            .into_iter()
            .find(|view| retired.contains(view)))
    }

    /// Returns views retired by merge operations that precede the supplied operation.
    fn retired_views_before(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<HashSet<ClusterViewId>, capnp::Error> {
        let mut retired = HashSet::new();
        let mut operations = self.load_cluster_operations()?;
        if !operations
            .iter()
            .any(|candidate| candidate.id == operation.id)
        {
            operations.push(operation.clone());
        }
        for candidate in Self::order_cluster_operations_by_dependency(operations) {
            if candidate.id == operation.id {
                break;
            }
            if candidate.dry_run || candidate.kind != ClusterOperationKind::Merge {
                continue;
            }
            if matches!(
                candidate.stage,
                ClusterOperationStage::Committed | ClusterOperationStage::Finalized
            ) {
                retired.extend(candidate.source_views.iter().copied());
            }
        }
        Ok(retired)
    }

    /// Orders operations so dependencies come first and unrelated rows remain stable.
    ///
    /// Wall clocks and operation ids only provide a tie-breaker for independent work. They cannot
    /// place a chained operation before a dependency, because doing so can make the dependency's
    /// destination look retired before the local node has entered it.
    fn order_cluster_operations_by_dependency(
        mut pending: Vec<ClusterOperationRecord>,
    ) -> Vec<ClusterOperationRecord> {
        pending.sort_by_key(ClusterOperationRecord::lineage_order_key);
        let known_ids = pending
            .iter()
            .map(|operation| operation.id)
            .collect::<HashSet<_>>();
        let mut ordered_ids = HashSet::with_capacity(pending.len());
        let mut ordered = Vec::with_capacity(pending.len());

        while !pending.is_empty() {
            let next = pending.iter().position(|operation| {
                operation.dependency_operation_ids.iter().all(|dependency| {
                    !known_ids.contains(dependency) || ordered_ids.contains(dependency)
                })
            });
            let Some(next) = next else {
                // Cycles are rejected while operations are non-terminal. Keep corrupt terminal
                // history deterministic here so reconciliation remains bounded.
                ordered.extend(pending);
                break;
            };
            let operation = pending.remove(next);
            ordered_ids.insert(operation.id);
            ordered.push(operation);
        }

        ordered
    }

    /// Returns the local state of every immutable causal dependency.
    fn cluster_operation_dependency_state(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<ClusterOperationDependencyState, capnp::Error> {
        if self.cluster_operation_has_dependency_cycle(operation)? {
            return Ok(ClusterOperationDependencyState::Cycle);
        }

        let mut waiting = false;
        for dependency_id in &operation.dependency_operation_ids {
            let Some(dependency) = self.load_cluster_operation(*dependency_id)? else {
                waiting = true;
                continue;
            };
            match dependency.stage {
                ClusterOperationStage::Finalized => {}
                ClusterOperationStage::Aborted => {
                    return Ok(ClusterOperationDependencyState::Blocked(*dependency_id));
                }
                ClusterOperationStage::Proposed
                | ClusterOperationStage::Prepared
                | ClusterOperationStage::Committed => {
                    waiting = true;
                }
            }
        }
        if waiting {
            Ok(ClusterOperationDependencyState::Waiting)
        } else {
            Ok(ClusterOperationDependencyState::Ready)
        }
    }

    /// Returns whether the locally known dependency graph reaches the operation itself.
    fn cluster_operation_has_dependency_cycle(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<bool, capnp::Error> {
        let mut pending = operation.dependency_operation_ids.clone();
        let mut visited = HashSet::new();
        while let Some(dependency_id) = pending.pop() {
            if dependency_id == operation.id {
                return Ok(true);
            }
            if !visited.insert(dependency_id) {
                continue;
            }
            if let Some(dependency) = self.load_cluster_operation(dependency_id)? {
                pending.extend(dependency.dependency_operation_ids);
            }
        }
        Ok(false)
    }

    /// Returns whether an operation has no missing or unfinished causal dependency.
    pub(in crate::topology) fn operation_ready_to_progress(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<bool, capnp::Error> {
        Ok(!matches!(
            self.cluster_operation_dependency_state(operation)?,
            ClusterOperationDependencyState::Waiting
        ))
    }

    /// Returns whether an operation stage is terminal and no longer participates in the fence.
    fn operation_stage_is_terminal(stage: ClusterOperationStage) -> bool {
        matches!(
            stage,
            ClusterOperationStage::Finalized | ClusterOperationStage::Aborted
        )
    }

    /// Returns whether a pending operation is allowed to advance from this node's active view.
    ///
    /// Split operations normally advance from their source view. An assigned target is accepted
    /// only when this operation durably installed it before a crash. Merge operations can be
    /// driven by either side because both partitions must converge.
    fn cluster_operation_can_progress_from_active_view(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<bool, capnp::Error> {
        let active_view = self.active_cluster_view();
        match operation.kind {
            ClusterOperationKind::Merge => {
                if operation.target_views.is_empty() {
                    return Err(capnp::Error::failed(format!(
                        "merge operation {} missing target view",
                        operation.id
                    )));
                }
                Ok(operation.source_views.contains(&active_view)
                    || operation.target_views.contains(&active_view))
            }
            ClusterOperationKind::Split => {
                if operation.source_views.contains(&active_view) {
                    return Ok(true);
                }
                Ok(self.recoverable_split_target(operation)? == Some(active_view))
            }
        }
    }

    /// Returns the next ready non-finalized cluster operation, if any.
    pub(in crate::topology) fn active_cluster_operation(
        &self,
    ) -> Result<Option<ClusterOperationRecord>, capnp::Error> {
        let mut active = Vec::new();
        for operation in self.load_cluster_operations()? {
            if self.operation_is_ready_non_terminal(&operation)? {
                active.push(operation);
            }
        }

        active.sort_by_key(ClusterOperationRecord::lineage_order_key);

        Ok(active.into_iter().next())
    }

    /// Returns the next ready non-finalized operation excluding one specific id.
    pub(in crate::topology) fn active_cluster_operation_excluding(
        &self,
        excluded_operation_id: Uuid,
    ) -> Result<Option<ClusterOperationRecord>, capnp::Error> {
        let mut active = Vec::new();
        for operation in self.load_cluster_operations()? {
            if operation.id != excluded_operation_id
                && self.operation_is_ready_non_terminal(&operation)?
            {
                active.push(operation);
            }
        }

        active.sort_by_key(ClusterOperationRecord::lineage_order_key);

        Ok(active.into_iter().next())
    }

    /// Returns whether an operation can currently take the local progress gate.
    fn operation_is_ready_non_terminal(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<bool, capnp::Error> {
        if operation.dry_run || Self::operation_stage_is_terminal(operation.stage) {
            return Ok(false);
        }

        match self.cluster_operation_dependency_state(operation)? {
            ClusterOperationDependencyState::Waiting => Ok(false),
            ClusterOperationDependencyState::Blocked(_)
            | ClusterOperationDependencyState::Cycle => Ok(true),
            ClusterOperationDependencyState::Ready => {
                self.cluster_operation_can_progress_from_active_view(operation)
            }
        }
    }

    /// Rejects one mutating action while a split/merge operation is still in progress.
    pub(crate) fn ensure_no_active_cluster_operation(
        &self,
        action: &str,
    ) -> Result<(), capnp::Error> {
        let Some(operation) = self.active_cluster_operation()? else {
            return Ok(());
        };

        Err(capnp::Error::failed(format!(
            "cannot {action} while cluster operation {} ({:?}/{:?}) is in progress",
            operation.id, operation.kind, operation.stage
        )))
    }

    /// Rejects peer joins during active split operations to avoid assignment ambiguity.
    pub(crate) fn ensure_join_allowed(&self) -> Result<(), capnp::Error> {
        let Some(operation) = self.active_cluster_operation()? else {
            return Ok(());
        };

        if operation.kind == ClusterOperationKind::Split {
            return Err(capnp::Error::failed(format!(
                "cannot register peer while split operation {} ({:?}) is in progress",
                operation.id, operation.stage
            )));
        }
        if self.runtime.registry_cluster.get().is_some() {
            return Err(capnp::Error::failed(format!(
                "cannot register peer while merge operation {} ({:?}) is in progress",
                operation.id, operation.stage,
            )));
        }

        Ok(())
    }

    /// Persists a target view and its source-view retirement work in one local transaction.
    fn persist_cluster_transition_view(
        &self,
        operation: &ClusterOperationRecord,
        transition: &ClusterTransition,
        out_of_view_node_ids: &HashSet<Uuid>,
    ) -> Result<(), capnp::Error> {
        self.stores
            .cluster_view_store
            .install_cluster_transition(
                operation.id,
                transition.local_target_view,
                &operation.source_views,
                out_of_view_node_ids,
            )
            .map_err(|err| capnp::Error::failed(err.to_string()))
    }

    /// Publishes every locally pending view retirement and clears completed local work.
    ///
    /// The active-view transaction records this work before the process changes views. Repeating
    /// the publication after a crash is safe because retirement only moves to a higher epoch.
    pub(crate) async fn publish_pending_view_retirements(&self) -> Result<usize, capnp::Error> {
        let pending = self
            .stores
            .cluster_view_store
            .pending_view_retirements()
            .map_err(|err| capnp::Error::failed(err.to_string()))?;
        let mut completed = 0usize;

        for retired_view in pending {
            self.stores
                .cluster_view_store
                .retire_view(retired_view)
                .await
                .map_err(|err| {
                    capnp::Error::failed(format!(
                        "publish cluster view retirement for {retired_view}: {err}"
                    ))
                })?;
            self.stores
                .cluster_view_store
                .complete_view_retirement(retired_view)
                .map_err(|err| {
                    capnp::Error::failed(format!(
                        "complete cluster view retirement for {retired_view}: {err}"
                    ))
                })?;
            completed = completed.saturating_add(1);
        }

        Ok(completed)
    }

    /// Returns true when an error represents a stale commit precondition mismatch.
    pub(in crate::topology) fn is_commit_precondition_failure(err: &capnp::Error) -> bool {
        err.to_string().contains(COMMIT_PRECONDITION_FAILURE_PREFIX)
    }

    /// Persists a cluster operation record in the replicated durable operation store.
    pub(in crate::topology) async fn persist_cluster_operation(
        &self,
        op: &ClusterOperationRecord,
    ) -> Result<(), capnp::Error> {
        self.stores
            .cluster_operations
            .put_record(op)
            .await
            .map_err(|e| capnp::Error::failed(e.to_string()))?;
        if !op.dry_run {
            self.persist_operation_cluster_name_hints(op).await?;
        }
        Ok(())
    }

    /// Loads a cluster operation record by id from the replicated durable operation store.
    pub(in crate::topology) fn load_cluster_operation(
        &self,
        id: Uuid,
    ) -> Result<Option<ClusterOperationRecord>, capnp::Error> {
        self.stores
            .cluster_operations
            .get_record(id)
            .map_err(|e| capnp::Error::failed(e.to_string()))
    }

    /// Loads all operation records from the replicated durable operation store.
    pub(in crate::topology) fn load_cluster_operations(
        &self,
    ) -> Result<Vec<ClusterOperationRecord>, capnp::Error> {
        self.stores
            .cluster_operations
            .list_records()
            .map_err(|e| capnp::Error::failed(e.to_string()))
    }

    /// Parses a cluster operation id from raw RPC bytes, enforcing UUID byte length.
    pub(in crate::topology) fn operation_id_from_data(
        data: capnp::data::Reader<'_>,
    ) -> Result<Uuid, capnp::Error> {
        let id_bytes: [u8; 16] = data
            .try_into()
            .map_err(|_| capnp::Error::failed("cluster operation id must be 16 bytes".into()))?;
        Ok(Uuid::from_bytes(id_bytes))
    }

    /// Parses, sorts, and deduplicates operation ids from an RPC dependency list.
    pub(in crate::topology) fn operation_ids_from_data_list(
        reader: capnp::data_list::Reader<'_>,
    ) -> Result<Vec<Uuid>, capnp::Error> {
        let mut operation_ids = Vec::with_capacity(reader.len() as usize);
        for data in reader.iter() {
            operation_ids.push(Self::operation_id_from_data(data?)?);
        }
        operation_ids.sort_unstable();
        operation_ids.dedup();
        Ok(operation_ids)
    }

    /// Updates an operation stage, appends stage details, and persists the updated record.
    ///
    /// Learned terminal rows can race with an already-running local progress task. Before writing
    /// the requested stage, re-read the durable row and refuse to overwrite a strictly newer stage.
    /// This keeps a late stale-precondition abort from replacing a committed/finalized operation.
    async fn update_cluster_operation_stage(
        &self,
        operation: &mut ClusterOperationRecord,
        stage: ClusterOperationStage,
        detail: &str,
    ) -> Result<bool, capnp::Error> {
        if let Some(current) = self.load_cluster_operation(operation.id)?
            && Self::stage_rank(current.stage) > Self::stage_rank(stage)
        {
            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                current_stage = ?current.stage,
                requested_stage = ?stage,
                "skipping stale cluster operation stage update"
            );
            *operation = current;
            return Ok(false);
        }

        operation.stage = stage;
        operation.updated_at_unix_ms = Self::now_unix_ms();
        if !detail.is_empty() {
            operation.details = format!("{} | {}", operation.details, detail);
        }
        self.persist_cluster_operation(operation).await?;
        Ok(true)
    }

    /// Tombstones old terminal operations so replicated operation history stays bounded.
    pub(in crate::topology) async fn garbage_collect_cluster_operations(
        &self,
    ) -> Result<usize, capnp::Error> {
        let mut terminal = self
            .load_cluster_operations()?
            .into_iter()
            .filter(|operation| {
                matches!(
                    operation.stage,
                    ClusterOperationStage::Finalized | ClusterOperationStage::Aborted
                )
            })
            .collect::<Vec<_>>();

        if terminal.len() <= CLUSTER_OPERATION_FINALIZED_RETENTION_COUNT {
            return Ok(0);
        }

        let paused_split = self
            .stores
            .cluster_view_store
            .split_with_paused_view_writes()
            .map_err(|error| capnp::Error::failed(error.to_string()))?;
        terminal.sort_by(|left, right| {
            right
                .updated_at_unix_ms
                .cmp(&left.updated_at_unix_ms)
                .then_with(|| right.id.cmp(&left.id))
        });

        // A terminal row is still an immutable repair intent for a node that was offline during
        // the transition. Keep it for longer than the key cleanup window before count-based
        // compaction can tombstone it.
        let intent_retention_ms = crate::config::store_gc_runtime_config()
            .policy
            .tombstone_min_retention_ms
            .saturating_mul(2);
        let eligible_before_unix_ms = Self::now_unix_ms().saturating_sub(intent_retention_ms);
        let to_delete = terminal
            .into_iter()
            .skip(CLUSTER_OPERATION_FINALIZED_RETENTION_COUNT)
            .filter(|operation| {
                Some(operation.id) != paused_split
                    && operation.updated_at_unix_ms <= eligible_before_unix_ms
            })
            .map(|operation| operation.id)
            .collect::<Vec<_>>();
        if to_delete.is_empty()
            || !self
                .cluster_operation_gc_has_global_sync_frontier(Self::now_unix_ms())
                .await?
        {
            return Ok(0);
        }
        let removed = self
            .stores
            .cluster_operations
            .delete_many(&to_delete)
            .await
            .map_err(|err| capnp::Error::failed(err.to_string()))?;
        if removed > 0 {
            info!(
                target: "cluster_view",
                removed,
                retained = CLUSTER_OPERATION_FINALIZED_RETENTION_COUNT,
                "garbage-collected terminal cluster operations"
            );
        }

        Ok(removed)
    }

    /// Proves every known cluster-wide peer has the metadata needed before intent deletion.
    ///
    /// This frontier is deliberately independent of operation completion. Nodes apply transitions
    /// without acknowledgements and cleanup waits for ordinary anti-entropy root equality so an
    /// offline participant cannot lose the only durable copy of its assignment or target key.
    async fn cluster_operation_gc_has_global_sync_frontier(
        &self,
        now_unix_ms: u64,
    ) -> Result<bool, capnp::Error> {
        let remote_peers = self
            .deps
            .registry
            .known_peers_unscoped()
            .map_err(|err| capnp::Error::failed(format!("load operation GC peers: {err}")))?;
        let cluster_view = self.active_cluster_view();
        let root_schema_version = self.supported_root_schema_version();
        let roots = [
            (
                Domain::Peers,
                self.stores
                    .peers
                    .root_digest_at_version(root_schema_version)
                    .await
                    .map_err(|err| capnp::Error::failed(err.to_string()))?,
            ),
            (
                Domain::ClusterViews,
                self.stores
                    .cluster_view_store
                    .root_digest_at_version(root_schema_version)
                    .await
                    .map_err(|err| capnp::Error::failed(err.to_string()))?,
            ),
            (
                Domain::SecretMasterKeys,
                self.stores
                    .secret_master_keys
                    .root_digest_at_version(root_schema_version)
                    .await
                    .map_err(|err| capnp::Error::failed(err.to_string()))?,
            ),
            (
                Domain::ClusterOperations,
                self.stores
                    .cluster_operations
                    .domain_store()
                    .root_digest_at_version(root_schema_version)
                    .await
                    .map_err(|err| capnp::Error::failed(err.to_string()))?,
            ),
        ];
        let progress = self.deps.sync.gc_progress();
        Ok(roots.into_iter().all(|(domain, root_digest)| {
            progress
                .barrier_for_domain(
                    remote_peers.iter().copied(),
                    domain,
                    cluster_view,
                    root_schema_version,
                    root_digest,
                    now_unix_ms,
                )
                .is_some()
        }))
    }

    /// Applies a split/merge cluster transition and installs its target active view.
    pub(in crate::topology) async fn apply_cluster_transition(
        &self,
        operation: &ClusterOperationRecord,
    ) -> Result<(), capnp::Error> {
        if self
            .stores
            .cluster_operations
            .commit_side_effects_applied(operation.id)
            .map_err(|err| capnp::Error::failed(err.to_string()))?
        {
            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                stage = ?operation.stage,
                "skipping already-applied operation commit side effects"
            );
            return Ok(());
        }

        self.ensure_cluster_transition_can_apply(operation)?;

        let source_view = self.active_cluster_view();
        let transition = self.transition_for_operation(operation)?;
        let out_of_view_node_ids = self.out_of_view_node_ids_for_transition(&transition)?;
        if transition.is_split() && source_view != transition.local_target_view {
            self.registry_catalog()
                .activate_split_catalog(
                    source_view,
                    operation.id,
                    transition.local_target_view,
                    self.runtime.registry_cluster.get().is_some(),
                )
                .map_err(|error| {
                    capnp::Error::failed(format!(
                        "install registry for split child {}: {error}",
                        transition.local_target_view
                    ))
                })?;

            let prunes_partitioned_state = transition.split_service_policy
                == SplitServicePolicy::Partitioned
                || transition.split_network_policy == SplitNetworkPolicy::Isolate;
            if prunes_partitioned_state {
                self.stores
                    .cluster_view_store
                    .pause_split_view_writes(source_view, operation.id)
                    .map_err(|error| capnp::Error::failed(error.to_string()))?;
            }
        }
        let reports = self
            .run_cluster_transition_participants(&transition)
            .await?;
        if transition.is_merge() && self.runtime.registry_cluster.get().is_some() {
            self.registry_catalog()
                .install_merge_catalog(
                    operation.id,
                    self.active_cluster_view(),
                    transition.local_target_view,
                )
                .await
                .map_err(|error| {
                    capnp::Error::failed(format!(
                        "install registry for merge {}: {error}",
                        operation.id
                    ))
                })?;
        }
        self.persist_cluster_transition_view(operation, &transition, &out_of_view_node_ids)?;
        // Install the exact in-memory view before another await can admit
        // traffic from a node that the durable transition just removed.
        let previous =
            self.install_cluster_view(transition.local_target_view, out_of_view_node_ids.clone());
        info!(
            target: "cluster_view",
            operation_id = %transition.operation_id,
            local_target_index = ?transition.local_split_target_index,
            local_node_count = transition.local_view_node_ids.len(),
            out_of_view_node_count = out_of_view_node_ids.len(),
            "installed local cluster view"
        );
        for report in reports {
            info!(
                target: "cluster_view",
                operation_id = %transition.operation_id,
                participant = report.name,
                details = %report.render(),
                "applied cluster transition participant"
            );
        }

        match self.publish_pending_view_retirements().await {
            Ok(completed) if completed > 0 => {
                info!(
                    target: "cluster_view",
                    operation_id = %transition.operation_id,
                    completed,
                    "published source cluster view retirements"
                );
            }
            Ok(_) => {}
            Err(error) => {
                // The active-view transaction keeps this work pending for startup and metadata
                // reconciliation. Failing closed here retains old keys until publication succeeds.
                warn!(
                    target: "cluster_view",
                    operation_id = %transition.operation_id,
                    "deferred source cluster view retirement publication: {error}"
                );
            }
        }
        self.reconcile_secret_master_keys_for_view(transition.local_target_view)
            .await;
        self.deps.registry.clear().await;
        self.deps
            .service_reconcile_trigger
            .request_view_change_reconcile();
        match self
            .publish_local_cluster_node_count_with_operation(Some(operation.id))
            .await
        {
            Ok(true) => self.sync_once_now(),
            Ok(false) => {}
            Err(err) => {
                warn!(
                    target: "cluster_view",
                    operation_id = %transition.operation_id,
                    target_view = %transition.local_target_view,
                    "failed to publish cluster node count after cluster transition: {err}"
                );
            }
        }
        // Transition participants run against the source view. Wake service reconciliation only
        // after the target view, its master key, and the new peer-session scope are installed.
        if request_post_merge_service_reconcile(&transition, &self.deps.service_reconcile_trigger) {
            info!(
                target: "cluster_view",
                operation_id = %transition.operation_id,
                target_view = %transition.local_target_view,
                "requested service reconciliation after merge transition"
            );
        }
        self.stores
            .cluster_operations
            .mark_commit_side_effects_applied(operation.id)
            .map_err(|err| capnp::Error::failed(err.to_string()))?;
        let cleanup = match transition.kind {
            ClusterOperationKind::Merge => {
                self.registry_catalog().discard_merge_catalog(operation.id)
            }
            ClusterOperationKind::Split => self
                .registry_catalog()
                .discard_split_catalog(operation.id, transition.local_target_view),
        };
        if let Err(error) = cleanup {
            warn!(%error, operation_id = %operation.id, kind = ?transition.kind, "could not remove the staged registry data");
        }
        info!(
            target: "cluster_view",
            operation_id = %transition.operation_id,
            previous_view = %previous,
            target_view = %transition.local_target_view,
            "applied cluster transition"
        );

        Ok(())
    }

    /// Finds interrupted pruning that must finish before another operation can change the view.
    /// If the split aborted, parent-view sync can restore rows removed by local pruning.
    fn split_with_paused_view_writes(
        &self,
    ) -> Result<Option<ClusterOperationRecord>, capnp::Error> {
        let views = &self.stores.cluster_view_store;
        let Some(id) = views
            .split_with_paused_view_writes()
            .map_err(|error| capnp::Error::failed(error.to_string()))?
        else {
            return Ok(None);
        };
        let operation = self.load_cluster_operation(id)?.ok_or_else(|| {
            capnp::Error::failed(format!(
                "split {id} paused writes and has no operation record"
            ))
        })?;

        if operation.stage == ClusterOperationStage::Aborted {
            views
                .resume_aborted_split_view_writes(id)
                .map_err(|error| capnp::Error::failed(error.to_string()))?;
            return Ok(None);
        }

        Ok(Some(operation))
    }

    /// Returns whether a finalized merge still has local split scope to clear.
    ///
    /// A destination-side participant can already report the merge target view when it learns the
    /// finalized merge row. If any nodes remain outside the local view, this node has not run the
    /// merge transition locally and must replay it once to restore one shared view.
    pub(in crate::topology) async fn finalized_merge_requires_cluster_transition_replay(
        &self,
        operation: &ClusterOperationRecord,
    ) -> bool {
        operation.kind == ClusterOperationKind::Merge && !self.out_of_view_node_ids().is_empty()
    }

    /// Refreshes node-count metadata once when finalized history targets the active merge view.
    async fn refresh_active_merge_membership_metadata(
        &self,
        operations: &[ClusterOperationRecord],
    ) -> Result<(), capnp::Error> {
        let active_view = self.active_cluster_view();
        let has_active_merge = operations.iter().any(|operation| {
            !operation.dry_run
                && operation.kind == ClusterOperationKind::Merge
                && operation.stage == ClusterOperationStage::Finalized
                && operation.target_views.first() == Some(&active_view)
        });
        if !has_active_merge {
            return Ok(());
        }

        match self.publish_local_cluster_node_count().await {
            Ok(true) => {
                self.sync_once_now();
                debug!(
                    target: "cluster_view",
                    active_view = %active_view,
                    "refreshed finalized merge node-count metadata"
                );
            }
            Ok(false) => {
                debug!(
                    target: "cluster_view",
                    active_view = %active_view,
                    "finalized merge node-count metadata already current"
                );
            }
            Err(err) => {
                warn!(
                    target: "cluster_view",
                    active_view = %active_view,
                    "failed to publish cluster node count while refreshing finalized merge metadata: {err}"
                );
            }
        }

        Ok(())
    }

    /// Re-runs master-key adoption after a committed transition changes the active view.
    async fn reconcile_secret_master_keys_for_view(&self, view: ClusterViewId) {
        let reconciler = SecretMasterKeyReconciler::new(
            self.local.node.id,
            self.deps.registry.noise_keys(),
            self.deps.registry.clone(),
            self.stores.secret_master_keys.clone(),
            self.stores.secret_master_store.clone(),
            self.stores.secret_keyring.clone(),
            self.local.cluster_view.clone(),
        );

        match reconciler.reconcile_view(view).await {
            Ok(report)
                if report.current_waiting_for_descriptor || report.current_waiting_for_key =>
            {
                debug!(
                    target: "secrets",
                    cluster_view = %view,
                    waiting_for_descriptor = report.current_waiting_for_descriptor,
                    waiting_for_key = report.current_waiting_for_key,
                    "secret master-key current not yet adoptable after cluster transition"
                );
            }
            Ok(_) => {}
            Err(error) => {
                warn!(
                    target: "secrets",
                    cluster_view = %view,
                    "failed to reconcile secret master keys after cluster transition: {error:#}"
                );
            }
        }
    }

    /// Starts asynchronous local progression for a cluster operation if it is not a dry run.
    pub(in crate::topology) fn trigger_operation_progress(
        &self,
        operation_id: Uuid,
        dry_run: bool,
        announce_after_progress: bool,
    ) {
        if dry_run {
            return;
        }

        let topology = self.clone();
        tokio::task::spawn_local(async move {
            // Let the submitting RPC flush its durable Proposed result before key wrapping can
            // occupy this local executor thread for a large participant set.
            tokio::task::yield_now().await;
            if let Err(err) = topology
                .progress_cluster_operation(operation_id, announce_after_progress)
                .await
            {
                warn!(
                    target: "cluster_view",
                    operation_id = %operation_id,
                    "failed to progress cluster operation: {err}"
                );
            }
        });
    }

    /// Retries local split pruning even when no peer has sent newer operation metadata.
    pub(in crate::topology) async fn retry_paused_split(&self) -> Result<(), capnp::Error> {
        let paused = self
            .stores
            .cluster_view_store
            .split_with_paused_view_writes()
            .map_err(|error| capnp::Error::failed(error.to_string()))?;
        if let Some(id) = paused {
            self.progress_cluster_operation(id, false).await?;
        }

        Ok(())
    }

    /// Starts local progression for the next ready queued operation, if one exists.
    pub(crate) fn trigger_ready_cluster_operation_progress(&self) {
        match self.active_cluster_operation() {
            Ok(Some(operation)) => {
                self.trigger_operation_progress(operation.id, operation.dry_run, false)
            }
            Ok(None) => {}
            Err(err) => {
                warn!(
                    target: "cluster_view",
                    "failed to select ready cluster operation after metadata sync: {err}"
                );
            }
        }
    }

    /// Replays one finalized split/merge row when it still changes this node's cluster view.
    ///
    /// The replicated operation ledger can expose a terminal row before every participant has
    /// applied the local cluster transition. This method reconciles that gap for the current node:
    /// it ignores finalized rows outside the local lineage, applies the transition when the node is
    /// still on a source view, and refreshes already-target merge metadata without rerunning
    /// unrelated transition participants.
    pub(in crate::topology) async fn replay_finalized_cluster_transition_for_active_view(
        &self,
        operation: &ClusterOperationRecord,
        replay_context: &'static str,
    ) -> Result<bool, capnp::Error> {
        if operation.dry_run || operation.stage != ClusterOperationStage::Finalized {
            return Ok(false);
        }

        let Some(target) = self.finalized_cluster_transition_target(operation)? else {
            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                kind = ?operation.kind,
                active_view = %self.active_cluster_view(),
                replay_context,
                "skipping finalized operation outside local cluster lineage"
            );
            return Ok(false);
        };

        if self.active_cluster_view() == target {
            if self
                .finalized_merge_requires_cluster_transition_replay(operation)
                .await
            {
                if let Err(err) = self.apply_cluster_transition(operation).await {
                    if Self::is_commit_precondition_failure(&err) {
                        debug!(
                            target: "cluster_view",
                            operation_id = %operation.id,
                            replay_context,
                            "skipped finalized merge target-view commit replay due to commit precondition mismatch: {err}"
                        );
                        return Ok(false);
                    }
                    return Err(err);
                }
                return Ok(true);
            }

            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                kind = ?operation.kind,
                active_view = %self.active_cluster_view(),
                replay_context,
                "finalized operation already matches local active view"
            );
            return Ok(false);
        }

        if let Err(err) = self.apply_cluster_transition(operation).await {
            if Self::is_commit_precondition_failure(&err) {
                debug!(
                    target: "cluster_view",
                    operation_id = %operation.id,
                    replay_context,
                    "skipped finalized operation replay due to commit precondition mismatch: {err}"
                );
                return Ok(false);
            }
            return Err(err);
        }

        Ok(true)
    }

    /// Reconciles all finalized operation rows with this node's current active view.
    ///
    /// Call this at boundaries where local code is about to trust `active_cluster_view`.
    /// It removes the ambiguity between "the operation row is finalized" and "this node has
    /// applied the finalized transition locally."
    pub(crate) async fn reconcile_finalized_cluster_transitions_for_active_view(
        &self,
        replay_context: &'static str,
    ) -> Result<(), capnp::Error> {
        if let Some(split) = self.split_with_paused_view_writes()? {
            if split.stage != ClusterOperationStage::Finalized {
                self.trigger_operation_progress(split.id, false, false);
                return Ok(());
            }

            self.replay_finalized_cluster_transition_for_active_view(&split, replay_context)
                .await?;
        }

        let completed = self.publish_pending_view_retirements().await?;
        if completed > 0 {
            info!(
                target: "cluster_view",
                completed,
                replay_context,
                "completed pending source cluster view retirements"
            );
        }

        let operations =
            Self::order_cluster_operations_by_dependency(self.load_cluster_operations()?);

        for operation in &operations {
            let _ = self
                .replay_finalized_cluster_transition_for_active_view(operation, replay_context)
                .await?;
        }
        self.refresh_active_merge_membership_metadata(&operations)
            .await?;

        Ok(())
    }

    /// Returns the cheap local state that determines whether sync reconciliation has new work.
    fn cluster_operation_reconcile_fingerprint(&self) -> ClusterOperationReconcileFingerprint {
        ClusterOperationReconcileFingerprint {
            operation_generation: self.stores.cluster_operations.domain_store().change_clock(),
            active_view: self.active_cluster_view(),
        }
    }

    /// Reconciles changed operation rows learned through anti-entropy and wakes queued work.
    pub(crate) async fn reconcile_cluster_operations_after_sync(&self) -> Result<(), capnp::Error> {
        let _operation_guard = self.runtime.cluster_operation_gate.gate.lock().await;
        let fingerprint = self.cluster_operation_reconcile_fingerprint();
        let now = Instant::now();
        let requires_reconciliation = self
            .runtime
            .cluster_operation_reconcile
            .lock()
            .requires_reconciliation(fingerprint);
        if !requires_reconciliation {
            let run_gc = self
                .runtime
                .cluster_operation_reconcile
                .lock()
                .take_gc_if_due(now, CLUSTER_OPERATION_GC_CHECK_INTERVAL);
            if run_gc {
                let _ = self.garbage_collect_cluster_operations().await?;
            }
            return Ok(());
        }

        self.reconcile_finalized_cluster_transitions_for_active_view("sync reconciliation")
            .await?;
        self.trigger_ready_cluster_operation_progress();
        let _ = self.garbage_collect_cluster_operations().await?;
        let completed = self.cluster_operation_reconcile_fingerprint();
        self.runtime
            .cluster_operation_reconcile
            .lock()
            .mark_completed(completed, now);
        Ok(())
    }

    /// Progresses one operation forward based on its current persisted stage.
    pub(in crate::topology) async fn progress_cluster_operation(
        &self,
        operation_id: Uuid,
        announce_after_progress: bool,
    ) -> Result<(), capnp::Error> {
        let _guard = self.runtime.cluster_operation_gate.gate.lock().await;

        let paused_split = self.split_with_paused_view_writes()?;
        if let Some(split) = &paused_split
            && split.id != operation_id
        {
            self.trigger_operation_progress(split.id, false, false);
            return Ok(());
        }

        let mut operation = self.load_cluster_operation(operation_id)?.ok_or_else(|| {
            capnp::Error::failed(format!("cluster operation not found: {operation_id}"))
        })?;
        match self.cluster_operation_dependency_state(&operation)? {
            ClusterOperationDependencyState::Ready => {}
            ClusterOperationDependencyState::Waiting => {
                debug!(
                    target: "cluster_view",
                    operation_id = %operation.id,
                    dependencies = ?operation.dependency_operation_ids,
                    "cluster operation is waiting for dependencies"
                );
                return Ok(());
            }
            ClusterOperationDependencyState::Blocked(dependency_id) => {
                let detail = format!(
                    "aborted blocked_dependency: dependency operation {dependency_id} aborted"
                );
                self.update_cluster_operation_stage(
                    &mut operation,
                    ClusterOperationStage::Aborted,
                    &detail,
                )
                .await?;
                self.trigger_ready_cluster_operation_progress();
                return Ok(());
            }
            ClusterOperationDependencyState::Cycle => {
                self.update_cluster_operation_stage(
                    &mut operation,
                    ClusterOperationStage::Aborted,
                    "aborted dependency_cycle",
                )
                .await?;
                self.trigger_ready_cluster_operation_progress();
                return Ok(());
            }
        }
        if !Self::operation_stage_is_terminal(operation.stage)
            && let Some(retired_view) = self.operation_view_retired_by_prior_merge(&operation)?
        {
            let detail = format!(
                "aborted stale_precondition: {COMMIT_PRECONDITION_FAILURE_PREFIX}: operation={} kind={:?} view={} already retired",
                operation.id, operation.kind, retired_view
            );
            let updated = self
                .update_cluster_operation_stage(
                    &mut operation,
                    ClusterOperationStage::Aborted,
                    &detail,
                )
                .await?;
            if updated && operation.stage == ClusterOperationStage::Aborted {
                debug!(
                    target: "cluster_view",
                    operation_id = %operation.id,
                    stage = ?operation.stage,
                    retired_view = %retired_view,
                    "aborted stale cluster operation after prior lineage retirement"
                );
            }
            return Ok(());
        }
        if !self.cluster_operation_can_progress_from_active_view(&operation)? {
            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                kind = ?operation.kind,
                active_view = %self.active_cluster_view(),
                "cluster operation is outside local cluster lineage"
            );
            return Ok(());
        }

        // A split with local pruning in progress keeps its place until it can install the child.
        let earlier_operation = if paused_split.is_some() {
            None
        } else {
            self.active_cluster_operation()?
                .filter(|active| active.id != operation.id)
        };
        if let Some(active) = earlier_operation {
            debug!(
                target: "cluster_view",
                operation_id = %operation.id,
                active_operation = %active.id,
                "cluster operation is waiting behind earlier ready operation"
            );
            self.trigger_operation_progress(active.id, false, false);
            return Ok(());
        }

        match operation.stage {
            ClusterOperationStage::Proposed => {
                // The node selected to publish the keys also performs the volume
                // check below. Other nodes wait for its Prepared or Aborted row.
                // If that node is down, the existing deterministic fallback can
                // take over both jobs.
                if !self.publish_transition_key_material(&operation).await? {
                    debug!(
                        target: "cluster_view",
                        operation_id = %operation.id,
                        submitted_by_node_id = %operation.submitted_by_node_id,
                        "cluster operation is waiting for its deterministic key publisher"
                    );
                    return Ok(());
                }
                if operation.kind == ClusterOperationKind::Split {
                    match self.validate_replicated_volumes_for_split(&operation).await {
                        Ok(volume_group_count) => {
                            info!(
                                target: "cluster_view",
                                operation_id = %operation.id,
                                volume_group_count,
                                "validated replicated volumes for cluster split"
                            );
                        }
                        Err(error) => {
                            let detail = format!("aborted replicated_volume_split_safety: {error}");
                            let updated = self
                                .update_cluster_operation_stage(
                                    &mut operation,
                                    ClusterOperationStage::Aborted,
                                    &detail,
                                )
                                .await?;
                            if updated && operation.stage == ClusterOperationStage::Aborted {
                                warn!(
                                    target: "cluster_view",
                                    operation_id = %operation.id,
                                    "aborted unsafe cluster split: {error}"
                                );
                            }
                            return Ok(());
                        }
                    }
                    if let Err(error) = self.prepare_registry_for_split(&operation).await {
                        let detail = format!("aborted registry_split_safety: {error}");
                        self.update_cluster_operation_stage(
                            &mut operation,
                            ClusterOperationStage::Aborted,
                            &detail,
                        )
                        .await?;

                        return Ok(());
                    }
                } else {
                    match self.prepare_registry_for_merge(&operation).await {
                        Ok(true) => {}
                        Ok(false) => return Ok(()),
                        Err(error) => {
                            let detail = format!("aborted registry_merge_safety: {error:#}");
                            self.update_cluster_operation_stage(
                                &mut operation,
                                ClusterOperationStage::Aborted,
                                &detail,
                            )
                            .await?;

                            return Ok(());
                        }
                    }
                }
                if !self
                    .update_cluster_operation_stage(
                        &mut operation,
                        ClusterOperationStage::Prepared,
                        "prepared",
                    )
                    .await?
                    || operation.stage != ClusterOperationStage::Prepared
                {
                    return Ok(());
                }
                if let Err(err) = self.apply_cluster_transition(&operation).await {
                    if Self::is_commit_precondition_failure(&err) {
                        let updated = self
                            .update_cluster_operation_stage(
                                &mut operation,
                                ClusterOperationStage::Aborted,
                                &format!("aborted stale_precondition: {err}"),
                            )
                            .await?;
                        if updated && operation.stage == ClusterOperationStage::Aborted {
                            warn!(
                                target: "cluster_view",
                                operation_id = %operation.id,
                                stage = ?operation.stage,
                                "aborted cluster operation due to commit precondition mismatch: {err}"
                            );
                        }
                    } else {
                        return Err(err);
                    }
                } else if self
                    .update_cluster_operation_stage(
                        &mut operation,
                        ClusterOperationStage::Committed,
                        &format!("committed active_view={}", self.active_cluster_view()),
                    )
                    .await?
                    && operation.stage == ClusterOperationStage::Committed
                {
                    self.update_cluster_operation_stage(
                        &mut operation,
                        ClusterOperationStage::Finalized,
                        "finalized",
                    )
                    .await?;
                }
            }
            ClusterOperationStage::Prepared => {
                if let Err(err) = self.apply_cluster_transition(&operation).await {
                    if Self::is_commit_precondition_failure(&err) {
                        let updated = self
                            .update_cluster_operation_stage(
                                &mut operation,
                                ClusterOperationStage::Aborted,
                                &format!("aborted stale_precondition: {err}"),
                            )
                            .await?;
                        if updated && operation.stage == ClusterOperationStage::Aborted {
                            warn!(
                                target: "cluster_view",
                                operation_id = %operation.id,
                                stage = ?operation.stage,
                                "aborted cluster operation due to commit precondition mismatch: {err}"
                            );
                        }
                    } else {
                        return Err(err);
                    }
                } else if self
                    .update_cluster_operation_stage(
                        &mut operation,
                        ClusterOperationStage::Committed,
                        &format!("committed active_view={}", self.active_cluster_view()),
                    )
                    .await?
                    && operation.stage == ClusterOperationStage::Committed
                {
                    self.update_cluster_operation_stage(
                        &mut operation,
                        ClusterOperationStage::Finalized,
                        "finalized",
                    )
                    .await?;
                }
            }
            ClusterOperationStage::Committed => {
                if paused_split.is_some() {
                    self.apply_cluster_transition(&operation).await?;
                }

                self.update_cluster_operation_stage(
                    &mut operation,
                    ClusterOperationStage::Finalized,
                    "finalized",
                )
                .await?;
            }
            ClusterOperationStage::Finalized => {
                if paused_split.is_some() {
                    self.apply_cluster_transition(&operation).await?;
                } else {
                    self.replay_finalized_cluster_transition_for_active_view(
                        &operation,
                        "operation progress",
                    )
                    .await?;
                }
            }
            ClusterOperationStage::Aborted => {}
        }

        let _ = self.garbage_collect_cluster_operations().await?;
        drop(_guard);

        if announce_after_progress && !operation.dry_run {
            self.gossip_topology_event(TopologyEvent::ClusterMetadataChanged {
                operation_id,
                source_node_id: self.local.node.id,
            })
            .await?;
        }

        if let Some(next) = self.active_cluster_operation_excluding(operation_id)? {
            self.trigger_operation_progress(next.id, false, false);
        }

        Ok(())
    }

    /// Replays any non-finalized durable operation records so crashes do not strand topology changes.
    pub(crate) async fn replay_cluster_operations_on_startup(&self) -> Result<usize, capnp::Error> {
        let mut operations = self.load_cluster_operations()?;
        operations.sort_by_key(ClusterOperationRecord::lineage_order_key);

        let mut replayed = 0usize;
        for operation in operations {
            if operation.dry_run {
                continue;
            }
            if matches!(
                operation.stage,
                ClusterOperationStage::Finalized | ClusterOperationStage::Aborted
            ) {
                continue;
            }

            info!(
                target: "cluster_view",
                operation_id = %operation.id,
                stage = ?operation.stage,
                kind = ?operation.kind,
                "replaying pending cluster operation from durable store"
            );

            self.progress_cluster_operation(operation.id, true).await?;
            replayed = replayed.saturating_add(1);
        }

        info!(
            target: "cluster_view",
            replayed,
            "pending cluster operation startup replay complete"
        );

        let _ = self.garbage_collect_cluster_operations().await?;

        Ok(replayed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::operations::{SplitNetworkPolicy, SplitServicePolicy};
    use tokio::time::{Duration, timeout};

    /// A paused split must retry after a local write error even with no peer or new operation row.
    #[tokio::test]
    async fn split_metadata_tick_retries_paused_pruning() {
        use crate::cluster::operations::SplitNodeAssignment;
        use crate::runtime::set::RuntimeSet;
        use crate::runtime::testing::{
            IN_MEMORY_RUNTIME_BACKEND_KIND, new_in_memory_runtime_backend,
        };
        use crate::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode};
        use crate::store::replicated::workloads::WorkloadTables;
        use mantissa_net::noise::NoiseKeys;
        use mantissa_store::database::Database;
        use mantissa_store::table_set::TableSet;
        use std::sync::Arc;

        tokio::task::LocalSet::new()
            .run_until(Box::pin(async {
                let directory = tempfile::tempdir().expect("create split database directory");
                let db = Arc::new(
                    Database::create(directory.path().join("state.redb"))
                        .expect("open split database"),
                );
                let node_id = Uuid::new_v4();
                let node = HeadlessNode::new_with(
                    db.clone(),
                    node_id,
                    HeadlessKeys::new(
                        Arc::new(NoiseKeys::from_private_bytes([42; 32])),
                        ed25519_dalek::SigningKey::from_bytes(&[43; 32]),
                    ),
                    HeadlessConfig {
                        runtime_set: Some(RuntimeSet::singleton(
                            IN_MEMORY_RUNTIME_BACKEND_KIND,
                            new_in_memory_runtime_backend(),
                        )),
                        global_metadata_sync_tick: Some(Duration::from_secs(60)),
                        sync_tick: Some(Duration::from_secs(60)),
                        local_volume_root: Some(directory.path().join("volumes")),
                        ..HeadlessConfig::default()
                    },
                )
                .await
                .expect("start split participant");
                let topology = &node.controllers.topology;
                let parent = topology.active_cluster_view();
                let child =
                    ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
                let sibling =
                    ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
                let operation = ClusterOperationRecord {
                    id: Uuid::new_v4(),
                    submitted_by_node_id: node_id,
                    kind: ClusterOperationKind::Split,
                    stage: ClusterOperationStage::Committed,
                    dry_run: false,
                    created_at_unix_ms: 1,
                    dependency_operation_ids: Vec::new(),
                    source_views: vec![parent],
                    target_views: vec![child, sibling],
                    target_cluster_names: Vec::new(),
                    split_assignments: vec![
                        SplitNodeAssignment {
                            node_id,
                            target_index: 0,
                        },
                        SplitNodeAssignment {
                            node_id: Uuid::new_v4(),
                            target_index: 1,
                        },
                    ],
                    split_service_policy: SplitServicePolicy::Partitioned,
                    split_network_policy: SplitNetworkPolicy::default(),
                    merge_service_policy: MergeServicePolicy::default(),
                    updated_at_unix_ms: 1,
                    details: String::new(),
                };

                // Start from a committed split that paused parent writes before pruning.
                node.stores
                    .cluster_operations
                    .put_record(&operation)
                    .await
                    .expect("save committed split");
                node.stores
                    .cluster_view
                    .pause_split_view_writes(parent, operation.id)
                    .expect("persist pause");

                // Interrupt pruning with an unreadable row without changing the operation ledger.
                let unreadable_key = Uuid::new_v4();
                let transaction = db.begin_write().expect("open fault transaction");
                {
                    let mut workloads = transaction
                        .open_table(WorkloadTables::values())
                        .expect("open workload table");
                    workloads
                        .insert(
                            unreadable_key.as_bytes().as_slice(),
                            b"invalid register".as_slice(),
                        )
                        .expect("inject unreadable workload");
                }
                transaction.commit().expect("commit unreadable workload");

                // The first retry fails before installing the child. Keep the pause so parent sync cannot undo pruning.
                topology
                    .retry_paused_split()
                    .await
                    .expect_err("pruning must fail while a workload is unreadable");
                assert_eq!(topology.active_cluster_view(), parent);
                assert_eq!(
                    node.stores
                        .cluster_view
                        .split_with_paused_view_writes()
                        .expect("read split pause"),
                    Some(operation.id)
                );

                // Repair the workload table only. No peer or new operation record will prompt another attempt.
                let transaction = db.begin_write().expect("open recovery transaction");
                {
                    let mut workloads = transaction
                        .open_table(WorkloadTables::values())
                        .expect("open workload table");
                    workloads
                        .remove(unreadable_key.as_bytes().as_slice())
                        .expect("remove unreadable workload");
                }
                transaction.commit().expect("restore workload store");

                topology.periodic_global_metadata_sync_tick().await;

                // The metadata tick must finish the split, clear the pause, and finalize the operation.
                assert_eq!(topology.active_cluster_view(), child);
                assert_eq!(
                    node.stores
                        .cluster_view
                        .split_with_paused_view_writes()
                        .expect("read cleared split pause"),
                    None
                );
                let saved = node
                    .stores
                    .cluster_operations
                    .get_record(operation.id)
                    .expect("read split operation")
                    .expect("split operation");
                assert_eq!(saved.stage, ClusterOperationStage::Finalized);
            }))
            .await;
    }

    /// Builds one finalized merge row for causal-order tests.
    fn finalized_merge_operation(
        id: u128,
        created_at_unix_ms: u64,
        dependencies: &[u128],
    ) -> ClusterOperationRecord {
        ClusterOperationRecord {
            id: Uuid::from_u128(id),
            submitted_by_node_id: Uuid::from_u128(id),
            kind: ClusterOperationKind::Merge,
            stage: ClusterOperationStage::Finalized,
            dry_run: false,
            created_at_unix_ms,
            dependency_operation_ids: dependencies.iter().copied().map(Uuid::from_u128).collect(),
            source_views: Vec::new(),
            target_views: Vec::new(),
            target_cluster_names: Vec::new(),
            split_assignments: Vec::new(),
            split_service_policy: Default::default(),
            split_network_policy: Default::default(),
            merge_service_policy: Default::default(),
            updated_at_unix_ms: created_at_unix_ms,
            details: String::new(),
        }
    }

    /// Builds a transition with the requested kind and merge service policy.
    fn transition(
        kind: ClusterOperationKind,
        merge_service_policy: MergeServicePolicy,
    ) -> ClusterTransition {
        ClusterTransition {
            operation_id: Uuid::new_v4(),
            kind,
            local_target_view: ClusterViewId::legacy_default(),
            local_split_target_index: None,
            local_view_node_ids: HashSet::new(),
            out_of_view_node_ids: HashSet::new(),
            split_service_policy: SplitServicePolicy::default(),
            split_network_policy: SplitNetworkPolicy::default(),
            merge_service_policy,
        }
    }

    /// A completed rebalance merge should wake local service reconciliation.
    #[tokio::test]
    async fn post_merge_rebalance_requests_local_service_reconcile() {
        let trigger = ServiceReconcileTrigger::new();

        assert!(request_post_merge_service_reconcile(
            &transition(ClusterOperationKind::Merge, MergeServicePolicy::Rebalance),
            &trigger,
        ));
        timeout(Duration::from_millis(100), trigger.wait_for_reconcile())
            .await
            .expect("local service reconcile request");
    }

    /// Preserve merges should leave local service reconciliation on its normal tick.
    #[tokio::test]
    async fn post_merge_preserve_does_not_request_service_reconcile() {
        let trigger = ServiceReconcileTrigger::new();

        assert!(!request_post_merge_service_reconcile(
            &transition(ClusterOperationKind::Merge, MergeServicePolicy::Preserve),
            &trigger,
        ));
        assert!(
            timeout(Duration::from_millis(10), trigger.wait_for_reconcile())
                .await
                .is_err()
        );
    }

    /// Split transitions must not use the merge-specific service wakeup.
    #[tokio::test]
    async fn split_does_not_request_post_merge_service_reconcile() {
        let trigger = ServiceReconcileTrigger::new();

        assert!(!request_post_merge_service_reconcile(
            &transition(ClusterOperationKind::Split, MergeServicePolicy::Rebalance),
            &trigger,
        ));
        assert!(
            timeout(Duration::from_millis(10), trigger.wait_for_reconcile())
                .await
                .is_err()
        );
    }

    /// Operation-derived name timestamps must stay fixed while operation stages advance.
    #[test]
    fn cluster_name_hint_timestamp_uses_operation_creation_time() {
        let operation = ClusterOperationRecord {
            id: Uuid::new_v4(),
            submitted_by_node_id: Uuid::new_v4(),
            kind: ClusterOperationKind::Split,
            stage: ClusterOperationStage::Finalized,
            dry_run: false,
            created_at_unix_ms: 10,
            dependency_operation_ids: Vec::new(),
            source_views: Vec::new(),
            target_views: Vec::new(),
            target_cluster_names: Vec::new(),
            split_assignments: Vec::new(),
            split_service_policy: Default::default(),
            split_network_policy: Default::default(),
            merge_service_policy: Default::default(),
            updated_at_unix_ms: 20,
            details: String::new(),
        };

        assert_eq!(Topology::operation_cluster_name_timestamp(&operation), 10);
    }

    /// Ensures clock order cannot place a chained merge before its explicit dependency.
    #[test]
    fn cluster_operation_order_keeps_dependencies_first() {
        let dependency = finalized_merge_operation(2, 30, &[]);
        let chained = finalized_merge_operation(3, 20, &[2]);
        let independent = finalized_merge_operation(1, 10, &[]);

        let ordered = Topology::order_cluster_operations_by_dependency(vec![
            dependency,
            chained,
            independent,
        ]);
        assert_eq!(
            ordered
                .into_iter()
                .map(|operation| operation.id)
                .collect::<Vec<_>>(),
            [1, 2, 3].map(Uuid::from_u128).to_vec()
        );
    }

    /// Ensures committed operations cannot be overwritten by late stale-precondition aborts.
    #[test]
    fn cluster_operation_stage_rank_keeps_commit_terminal_over_abort() {
        assert!(
            Topology::stage_rank(ClusterOperationStage::Committed)
                > Topology::stage_rank(ClusterOperationStage::Aborted)
        );
        assert!(
            Topology::stage_rank(ClusterOperationStage::Finalized)
                > Topology::stage_rank(ClusterOperationStage::Aborted)
        );
        assert!(
            Topology::stage_rank(ClusterOperationStage::Aborted)
                > Topology::stage_rank(ClusterOperationStage::Prepared)
        );
    }
}
