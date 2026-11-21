use anyhow::Context;
use axum::body::Body;
use http::{Method, StatusCode};
use mantissa_registry::{Error, Result};
use uuid::Uuid;

use super::scrub::verify_repository;
use super::transport::{PeerOperation, ReplicaPlacement};
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{RegistryRepository, RepositoryPlacement};

impl RegistryCluster {
    /// Repairs files and repository indexes against the catalog pulled from current members.
    pub(crate) async fn verify_registry_restore(&self, view: ClusterViewId) -> anyhow::Result<()> {
        let _restore = self
            .state
            .mutations
            .try_write()
            .context("registry recovery is already running")?;
        let repositories = self.state.catalog.retained_repositories(view)?;
        for repository in repositories {
            if !repository.placement.holders.contains(&self.state.node) {
                continue;
            }
            let repo = std::sync::Arc::new(repository);
            if self.verify_restored_repository(repo.clone()).await.is_ok() {
                continue;
            }

            let mut repaired = false;
            for holder in self.other_holders(&repo.placement) {
                let operation = PeerOperation::RestoreRepository {
                    repository: repo.name.clone(),
                    placement: repo.placement.clone(),
                };
                let request = request(Method::POST, "/", Body::empty())?;
                let Ok(response) = self.route(holder, view, operation, request).await else {
                    continue;
                };
                if response.status() == StatusCode::NO_CONTENT {
                    repaired = true;
                    break;
                }
            }
            anyhow::ensure!(
                repaired,
                "could not recover registry repository {}",
                repo.name
            );
            self.verify_restored_repository(repo).await?;
        }

        Ok(())
    }

    /// Keeps digest checks off the peer and topology request loops.
    async fn verify_restored_repository(
        &self,
        repo: std::sync::Arc<RegistryRepository>,
    ) -> anyhow::Result<()> {
        let store = self.state.store.clone();

        tokio::task::spawn_blocking(move || verify_repository(&store, &repo)).await?
    }

    /// Rebuilds an image holder's missing repository using exact current manifest references.
    pub(super) async fn serve_repository_restore(
        &self,
        view: ClusterViewId,
        recipient: Uuid,
        repository: &str,
        placement: RepositoryPlacement,
    ) -> Result<()> {
        self.require_registry_ready(view)?;
        let _mutation = self.registry_mutation(view)?;
        self.check_restore_placement(view, recipient, repository, &placement)?;

        let release = self
            .state
            .catalog
            .retained_repositories(view)
            .map_err(catalog_error)?
            .into_iter()
            .find(|release| release.name == repository)
            .ok_or(Error::Unavailable)?;
        let replica = ReplicaPlacement::Restore(placement);
        self.copy_retained_releases(view, &release, &replica, recipient)
            .await
    }

    /// Accepts repair traffic only from another image holder in the current catalog.
    pub(super) fn authorize_restore_copy(
        &self,
        view: ClusterViewId,
        sender: Uuid,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        if !self.state.catalog.recovery_pending() {
            return Err(Error::Denied);
        }

        self.check_restore_placement(view, sender, repository, placement)
    }

    /// Checks that both ends currently hold the repository before transferring recovery data.
    fn check_restore_placement(
        &self,
        view: ClusterViewId,
        peer: Uuid,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        if !placement.holders.contains(&peer) || !placement.holders.contains(&self.state.node) {
            return Err(Error::Denied);
        }
        if self.local_placement(view, repository)?.as_ref() != Some(placement) {
            return Err(Error::Unavailable);
        }

        Ok(())
    }
}
