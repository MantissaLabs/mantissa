use std::collections::BTreeSet;
use std::io;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::RegistryCluster;
use super::scrub::verify_repository;
use crate::cluster::ClusterViewId;
use crate::cluster::operations::{
    ClusterOperationKind, ClusterOperationRecord, ClusterOperationStage,
};
use crate::store::replicated::registry_catalog::RegistryCatalogSnapshot;

/// Confirms the catalog and exact members this node saw while its registry was paused.
#[derive(Deserialize, Serialize)]
pub(crate) struct RegistryMergeMember {
    pub(crate) members: BTreeSet<Uuid>,
    pub(crate) catalog: RegistryCatalogSnapshot,
    pub(crate) guest: Option<String>,
}

impl RegistryCluster {
    /// Saves the merge pause before checking catalog records and the files this member holds.
    pub(crate) async fn prepare_registry_merge(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> anyhow::Result<Option<RegistryMergeMember>> {
        let _pause = self.state.mutations.write().await;
        anyhow::ensure!(
            !self.state.catalog.recovery_pending(),
            "the registry is still recovering"
        );
        self.require_view(view)?;
        if self.proposed_registry_merge(view, operation)?.is_none() {
            return Ok(None);
        }
        self.state
            .catalog
            .freeze_for_transition(view, operation)
            .await?;
        self.check_snapshot_keys(view).await?;

        let catalog = self.state.catalog.merge_snapshot(view)?;
        let mut members = BTreeSet::new();
        for (node, peer) in self.active_peers(view)? {
            anyhow::ensure!(peer.readiness.is_ready(), "node {node} is still syncing");
            members.insert(node);
        }
        let guest = self
            .state
            .catalog
            .guest_selection(view)?
            .map(|release| release.reference());

        let store = self.state.store.clone();
        let node = self.state.node;
        let snapshot = tokio::task::spawn_blocking(move || {
            for repository in &catalog.repositories {
                let holders = &repository.placement.holders;
                anyhow::ensure!(
                    holders.is_subset(&members),
                    "repository {} has image holders outside view {view}",
                    repository.name,
                );
                anyhow::ensure!(
                    holders.len() == usize::from(repository.placement.required_replicas),
                    "repository {} has too few image holders",
                    repository.name,
                );
                if holders.contains(&node) {
                    verify_repository(&store, repository).with_context(|| {
                        format!("verify repository {} on node {node}", repository.name)
                    })?;
                }
            }

            Ok::<_, anyhow::Error>(RegistryMergeMember {
                members,
                catalog,
                guest,
            })
        })
        .await??;

        self.require_view(view)?;
        Ok(Some(snapshot))
    }

    /// Accepts a merge plan only while writes are paused and the plan preserves local release records.
    pub(crate) async fn stage_registry_merge(
        &self,
        view: ClusterViewId,
        operation: Uuid,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        let _pause = self.state.mutations.write().await;
        self.require_view(view)?;
        let merge = self
            .proposed_registry_merge(view, operation)?
            .with_context(|| format!("registry merge {operation} is not proposed"))?;

        let catalog = &self.state.catalog;
        catalog.check_transition_frozen(view, &merge)?;
        let snapshot: RegistryCatalogSnapshot = serde_json::from_slice(bytes)?;
        let local = catalog.merge_snapshot(view)?;
        anyhow::ensure!(
            local.merge(snapshot.clone())? == snapshot,
            "registry merge {operation} omits local release records",
        );

        catalog.stage_merge_catalog(operation, bytes)?;
        Ok(())
    }

    /// Limits registry merge RPCs to the two views named in a durable pending operation.
    fn proposed_registry_merge(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> io::Result<Option<ClusterOperationRecord>> {
        let Some(saved) = self.state.operations.get_record(operation)? else {
            return Ok(None);
        };
        if saved.kind != ClusterOperationKind::Merge || saved.dry_run {
            return Ok(None);
        }
        if saved.stage != ClusterOperationStage::Proposed {
            return Ok(None);
        }

        Ok(
            (saved.source_views.contains(&view) || saved.target_views.contains(&view))
                .then_some(saved),
        )
    }
}
