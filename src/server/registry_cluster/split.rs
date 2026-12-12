use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

use anyhow::Context;
use axum::body::Body;
use futures::{StreamExt, TryStreamExt, stream};
use http::{Method, StatusCode};
use mantissa_registry::{Error, Result};
use tokio::sync::RwLockReadGuard;
use uuid::Uuid;

use super::transport::{PeerOperation, ReplicaPlacement};
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::cluster::operations::{
    ClusterOperationKind, ClusterOperationRecord, ClusterOperationStage,
};
use crate::store::replicated::registry_catalog::RepositoryPlacement;

const PARALLEL_FREEZES: usize = 16;
const FREEZE_TIMEOUT: Duration = Duration::from_secs(15);
const COPY_TIMEOUT: Duration = Duration::from_secs(3600);

impl RegistryCluster {
    /// Requires every child member to persist its catalog before the split reaches Prepared.
    pub(crate) async fn stage_split_catalogs(
        &self,
        view: ClusterViewId,
        operation: &ClusterOperationRecord,
    ) -> anyhow::Result<()> {
        let id = operation.id;
        stream::iter(
            operation
                .split_assignments
                .iter()
                .map(|assignment| async move {
                    let node = assignment.node_id;
                    self.send_split_step(
                        node,
                        view,
                        PeerOperation::StageSplitCatalog { operation: id },
                        COPY_TIMEOUT,
                    )
                    .await
                    .with_context(|| {
                        format!("could not stage the split registry catalog on node {node}")
                    })
                }),
        )
        .buffer_unordered(PARALLEL_FREEZES)
        .try_collect::<Vec<_>>()
        .await?;

        Ok(())
    }

    /// Builds the inactive catalog for the locally assigned child while the source is frozen.
    pub(super) async fn stage_local_split_catalog(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> Result<()> {
        let split = self.split_operation(view, operation)?;
        let catalog = &self.state.catalog;
        catalog
            .check_transition_frozen(view, &split)
            .map_err(catalog_error)?;
        let assignment = split
            .split_assignments
            .iter()
            .find(|assignment| assignment.node_id == self.state.node)
            .ok_or(Error::Denied)?;
        let target = split
            .target_views
            .get(assignment.target_index)
            .copied()
            .ok_or(Error::Denied)?;
        let members = split_members(&split, assignment.target_index);

        self.check_snapshot_keys(view).await?;

        catalog
            .stage_split_catalog(view, operation, target, &members)
            .await
            .map_err(catalog_error)
    }

    /// Couples the durable split pause with in-flight OCI and replica mutations.
    pub(super) fn registry_mutation(&self, view: ClusterViewId) -> Result<RwLockReadGuard<'_, ()>> {
        if self.state.catalog.recovery_pending() {
            return Err(Error::Unavailable);
        }
        let permit = self
            .state
            .mutations
            .try_read()
            .map_err(|_| Error::Unavailable)?;
        self.state
            .catalog
            .check_transition_writes(view, &self.state.operations)
            .map_err(catalog_error)?;

        Ok(permit)
    }

    /// Drains every active member before the coordinator can read the source release catalog.
    pub(crate) async fn freeze_split_members(
        &self,
        view: ClusterViewId,
        operation: &ClusterOperationRecord,
    ) -> anyhow::Result<()> {
        let id = operation.id;
        stream::iter(
            operation
                .split_assignments
                .iter()
                .map(|assignment| async move {
                    let node = assignment.node_id;
                    self.send_split_step(
                        node,
                        view,
                        PeerOperation::FreezeSplit { operation: id },
                        FREEZE_TIMEOUT,
                    )
                    .await
                    .with_context(|| format!("could not pause registry writes on node {node}"))
                }),
        )
        .buffer_unordered(PARALLEL_FREEZES)
        .try_collect::<Vec<_>>()
        .await?;

        Ok(())
    }

    /// Saves the pause under exclusive access so a crash cannot reopen writes mid-split.
    pub(super) async fn freeze_split(&self, view: ClusterViewId, operation: Uuid) -> Result<()> {
        let _freeze = self.state.mutations.write().await;
        self.require_registry_ready(view)?;
        let split = self.split_operation(view, operation)?;
        if split.stage != ClusterOperationStage::Proposed {
            return Err(Error::Unavailable);
        }

        self.state
            .catalog
            .freeze_for_transition(view, operation)
            .await
            .map_err(catalog_error)
    }

    /// Stages one verified copy per required image holder before saving the child placements.
    pub(crate) async fn prepare_split_registry(
        &self,
        view: ClusterViewId,
        operation: &ClusterOperationRecord,
    ) -> anyhow::Result<()> {
        let catalog = &self.state.catalog;
        catalog.check_transition_deletions(view)?;
        let members = self.candidates(view)?;
        let mut placements = BTreeMap::new();
        for repository in catalog.retained_repositories(view)? {
            for (index, target) in operation.target_views.iter().copied().enumerate() {
                let assigned = split_members(operation, index);
                if assigned.is_empty() {
                    continue;
                }

                let copies = repository.placement.required_replicas;
                let candidates = members
                    .iter()
                    .filter(|member| assigned.contains(&member.node))
                    .map(
                        |member| crate::store::replicated::registry_catalog::StorageCandidate {
                            node: member.node,
                            available_bytes: member.available_bytes,
                            failure_domain: member.failure_domain.clone(),
                        },
                    )
                    .collect::<Vec<_>>();
                let placement = catalog
                    .choose_holders(&repository.name, copies, copies, 1, &candidates)
                    .with_context(|| {
                        format!(
                            "repository {} cannot keep {copies} copies in child {target}",
                            repository.name
                        )
                    })?;
                placements.insert(
                    (target, repository.name.clone()),
                    (repository.placement.owner, placement),
                );
            }
        }

        // Validate every child before staging any data so insufficient replicas fail early.
        for ((target, repository), (owner, placement)) in &placements {
            let step = PeerOperation::StageSplitRepository {
                operation: operation.id,
                target: *target,
                repository: repository.clone(),
                placement: placement.clone(),
            };
            self.send_split_step(*owner, view, step, COPY_TIMEOUT)
                .await
                .with_context(|| {
                    format!(
                        "could not stage repository {repository} for child {target} on {:?}",
                        placement.holders
                    )
                })?;
        }

        let verified = placements
            .into_iter()
            .map(|(key, (_, placement))| (key, placement))
            .collect();
        catalog
            .save_split_placements(view, operation.id, verified)
            .await?;

        Ok(())
    }

    /// Sends a bounded control request over the source view's existing authenticated registry stream.
    async fn send_split_step(
        &self,
        node: Uuid,
        view: ClusterViewId,
        step: PeerOperation,
        timeout: Duration,
    ) -> Result<()> {
        let request = request(Method::POST, "/", Body::empty())?;
        let response = tokio::time::timeout(timeout, self.route(node, view, step, request))
            .await
            .map_err(|_| Error::Unavailable)??;
        if response.status() != StatusCode::NO_CONTENT {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Copies the frozen release and its tags without creating publication rows in the source view.
    pub(super) async fn stage_split_repository(
        &self,
        view: ClusterViewId,
        operation: Uuid,
        target: ClusterViewId,
        repository: &str,
        placement: RepositoryPlacement,
    ) -> Result<()> {
        let split = self.split_operation(view, operation)?;
        self.check_split_target(view, &split, target, &placement)?;
        let releases = self
            .state
            .catalog
            .retained_repositories(view)
            .map_err(catalog_error)?;
        let release = releases
            .into_iter()
            .find(|release| release.name == repository)
            .ok_or(Error::Unavailable)?;
        if release.placement.owner != self.state.node {
            return Err(Error::Denied);
        }

        let replica = ReplicaPlacement::Split {
            operation,
            target,
            placement: placement.clone(),
        };
        for holder in placement.holders {
            self.copy_retained_releases(view, &release, &replica, holder)
                .await?;
        }

        Ok(())
    }

    /// Gives split copy requests access only to named child members and current image holders.
    pub(super) fn authorize_split_copy(
        &self,
        view: ClusterViewId,
        source: Uuid,
        repository: &str,
        operation: Uuid,
        target: ClusterViewId,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        let split = self.split_operation(view, operation)?;
        self.check_split_target(view, &split, target, placement)?;
        if !placement.holders.contains(&self.state.node) {
            return Err(Error::Denied);
        }

        let source_placement = self
            .local_placement(view, repository)?
            .ok_or(Error::Unavailable)?;
        if source_placement.owner != source {
            return Err(Error::Denied);
        }
        if source_placement.required_replicas != placement.required_replicas {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Reads the durable split intent that authorizes a pause or a copy.
    fn split_operation(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> Result<ClusterOperationRecord> {
        let split = self
            .state
            .operations
            .get_record(operation)
            .map_err(io::Error::other)?
            .ok_or(Error::Unavailable)?;
        if split.kind != ClusterOperationKind::Split || split.dry_run {
            return Err(Error::Denied);
        }
        if split.source_views.as_slice() != [view] {
            return Err(Error::Denied);
        }
        if !split
            .split_assignments
            .iter()
            .any(|assignment| assignment.node_id == self.state.node)
        {
            return Err(Error::Denied);
        }

        Ok(split)
    }

    /// Rejects writes to a child outside the assigned membership or the durable pause.
    fn check_split_target(
        &self,
        view: ClusterViewId,
        split: &ClusterOperationRecord,
        target: ClusterViewId,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        self.state
            .catalog
            .check_transition_frozen(view, split)
            .map_err(catalog_error)?;
        self.state
            .catalog
            .check_placement(placement)
            .map_err(catalog_error)?;
        let target_index = split
            .target_views
            .iter()
            .position(|view| *view == target)
            .ok_or(Error::Denied)?;
        let assigned = split_members(split, target_index);
        if !placement.holders.is_subset(&assigned) {
            return Err(Error::Denied);
        }
        if placement.holders.len() != usize::from(placement.required_replicas) {
            return Err(Error::Unavailable);
        }

        Ok(())
    }
}

/// Reads the fixed assignment without recomputing labels while a split is in progress.
fn split_members(split: &ClusterOperationRecord, target_index: usize) -> BTreeSet<Uuid> {
    split
        .split_assignments
        .iter()
        .filter(|assignment| assignment.target_index == target_index)
        .map(|assignment| assignment.node_id)
        .collect()
}
