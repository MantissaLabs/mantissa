use mantissa_health::Status as HealthStatus;

use super::Topology;
use crate::store::replicated::registry_catalog::{
    CatalogError, RegistryCatalog, RepositoryPlacement, StorageCandidate,
};

impl Topology {
    /// Exposes the active catalog shared by admission, registry admin, and cluster sync.
    pub fn registry_catalog(&self) -> &RegistryCatalog {
        self.deps.sync.registry_catalog()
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
