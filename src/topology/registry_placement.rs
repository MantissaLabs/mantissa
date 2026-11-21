use mantissa_health::Status as HealthStatus;
use mantissa_protocol::sync::Domain;

use super::Topology;
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{
    CatalogError, RegistryCatalog, RepositoryPlacement, StorageCandidate,
};

impl Topology {
    /// Attaches the registry once its peer transport and content store have been built.
    pub(crate) fn set_registry_cluster(
        &self,
        registry: crate::server::registry_cluster::RegistryCluster,
    ) {
        let _ = self.runtime.registry_cluster.set(registry);
    }

    /// Exposes the active catalog shared by admission, registry admin, and cluster sync.
    pub fn registry_catalog(&self) -> &RegistryCatalog {
        self.deps.sync.registry_catalog()
    }

    /// Reopens a restored registry only after every current survivor confirms the same catalog.
    pub(super) async fn finish_registry_restore_after_sync(
        &self,
        view: ClusterViewId,
    ) -> anyhow::Result<()> {
        let catalog = self.registry_catalog();
        if !catalog.recovery_pending() {
            return Ok(());
        }
        let Some(registry) = self.runtime.registry_cluster.get() else {
            return Ok(());
        };
        let Some(root) = self.restored_registry_root(view).await? else {
            return Ok(());
        };

        registry.verify_registry_restore(view).await?;
        if self.restored_registry_root(view).await? != Some(root) {
            return Ok(());
        }

        catalog.finish_restore(view)?;
        tracing::info!(%view, "registry recovery finished");

        Ok(())
    }

    /// Requires positive peer evidence so a restored cluster cannot confirm its own old backup.
    async fn restored_registry_root(
        &self,
        view: ClusterViewId,
    ) -> anyhow::Result<Option<[u8; 16]>> {
        if self.active_cluster_view() != view {
            return Ok(None);
        }
        let peers: Vec<_> = self
            .deps
            .registry
            .peer_values_snapshot()?
            .into_iter()
            .map(|(node, _)| node)
            .filter(|node| *node != self.local.node.id)
            .collect();
        if !self.registry_catalog().has_original_restore_peer(&peers) {
            return Ok(None);
        }
        let Some(count) = self
            .stores
            .cluster_view_store
            .winning_cluster_node_count_for(view.cluster_id)?
        else {
            return Ok(None);
        };
        if count.source_view != view || count.node_count as usize != peers.len() + 1 {
            return Ok(None);
        }

        let schema = self.supported_root_schema_version();
        let entry = self.registry_catalog().sync_entry(view)?;
        let root = entry.store.root_digest_at_version(schema).await?;
        let proof = self.deps.sync.gc_progress().barrier_for_domain(
            peers,
            Domain::RegistryCatalog,
            view,
            schema,
            root,
            Self::now_unix_ms(),
        );

        Ok(proof.map(|_| root))
    }

    /// Chooses registry holders from ready members that can store the requested repository bytes.
    pub async fn plan_registry_placement(
        &self,
        repository: &str,
        needed_bytes: u64,
    ) -> Result<RepositoryPlacement, CatalogError> {
        let view = self.active_cluster_view();
        let catalog = self.registry_catalog();
        let existing = catalog.placements(view, repository)?;
        if !existing.is_empty() {
            return catalog
                .plan_placement(view, repository, needed_bytes, &[])
                .await;
        }

        let capacity = catalog.storage_capacity(view)?;
        let health = self.deps.health_monitor.snapshot();
        let peers = self
            .deps
            .registry
            .peer_values_snapshot()
            .map_err(std::io::Error::other)?;
        let mut candidates = Vec::new();
        for (node, peer) in peers {
            let Some(available_bytes) = capacity.get(&node).copied() else {
                continue;
            };
            if !self.includes_in_active_view(&node) || !peer.readiness.is_ready() {
                continue;
            }
            if peer.scheduling.drain_requested
                || matches!(health.get(&node), Some(HealthStatus::Down))
            {
                continue;
            }

            let failure_domain = peer
                .labels
                .labels
                .iter()
                .find(|label| label.key == "registry.failure-domain")
                .map(|label| label.value.clone());
            candidates.push(StorageCandidate {
                node,
                available_bytes,
                failure_domain,
            });
        }

        catalog
            .plan_placement(view, repository, needed_bytes, &candidates)
            .await
    }
}
