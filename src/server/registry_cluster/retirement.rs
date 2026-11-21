use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{Method, StatusCode};
use mantissa_registry::{Digest, Error, ManifestReference, Result};
use uuid::Uuid;

use super::transport::{PeerOperation, ReplicaPlacement};
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{PublicationState, RepositoryPlacement};

impl RegistryCluster {
    /// Blocks a new publication of a digest that the catalog already marked for retirement.
    pub(super) fn check_publication_open(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<()> {
        let state = self
            .0
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        if state == Some(PublicationState::Retiring) {
            return Err(Error::Retiring);
        }

        Ok(())
    }

    /// Stops new admissions at every current image holder before acknowledging retirement.
    pub(super) async fn retire_manifest(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        digest: Digest,
    ) -> Result<Response> {
        let publication = self
            .0
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        if publication.is_none() {
            return Err(Error::ManifestUnknown);
        }

        self.record_retirement(view, repository, digest).await?;
        let replica = ReplicaPlacement::Current(placement.clone());
        for holder in self.other_holders(placement) {
            self.retire_on_holder(view, repository, &replica, holder, digest)
                .await?;
        }
        self.require_view(view)?;

        Ok(StatusCode::ACCEPTED.into_response())
    }

    /// Carries the retirement record to a current or replacement image holder.
    pub(super) async fn retire_on_holder(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &ReplicaPlacement,
        holder: Uuid,
        digest: Digest,
    ) -> Result<()> {
        let operation = PeerOperation::RetireManifest {
            placement: placement.clone(),
            repository: repository.to_owned(),
            digest,
        };
        let response = self
            .route(
                holder,
                view,
                operation,
                request(Method::DELETE, "/", Body::empty())?,
            )
            .await?;
        if response.status() != StatusCode::ACCEPTED {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Keeps the digest readable while stopping new admissions in the current cluster view.
    pub(super) async fn record_retirement(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<()> {
        self.require_view(view)?;
        let local = self
            .0
            .store
            .manifest_info(repository, ManifestReference::Digest(digest))?;
        if local.is_none() {
            return Err(Error::ManifestUnknown);
        }

        self.0
            .catalog
            .retire(view, repository, digest)
            .await
            .map_err(catalog_error)?;

        Ok(())
    }
}
