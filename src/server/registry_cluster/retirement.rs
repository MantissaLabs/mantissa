use axum::body::Body;
use axum::response::{IntoResponse, Response};
use futures::future::try_join_all;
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
            .state
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        if matches!(
            state,
            Some(PublicationState::Retiring | PublicationState::Deleted)
        ) {
            return Err(Error::Retiring);
        }

        Ok(())
    }

    /// Stops new admissions at the image holders and waits for their earlier submissions.
    pub(super) async fn retire_manifest(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        digest: Digest,
    ) -> Result<Response> {
        let publication = self
            .state
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        if publication.is_none() {
            return Err(Error::ManifestUnknown);
        }
        if publication == Some(PublicationState::Deleted) {
            return Ok(StatusCode::ACCEPTED.into_response());
        }

        self.record_retirement(view, repository, digest).await?;

        let replica = ReplicaPlacement::Current(placement.clone());
        let updates = self
            .other_holders(placement)
            .map(|holder| self.retire_on_holder(view, repository, &replica, holder, digest));
        try_join_all(updates).await?;

        // A submission can read from any image holder until all of them record retirement.
        let waits = self
            .other_holders(placement)
            .map(|holder| self.wait_on_image_holder(view, repository, placement, holder, digest));
        tokio::try_join!(
            try_join_all(waits),
            self.confirm_retirement_submissions(view, repository, digest),
        )?;
        self.require_view(view)?;

        Ok(StatusCode::ACCEPTED.into_response())
    }

    /// Asks an image holder to wait for submissions after every image holder has recorded retirement.
    async fn wait_on_image_holder(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        holder: Uuid,
        digest: Digest,
    ) -> Result<()> {
        let operation = PeerOperation::WaitForRetirementSubmissions {
            placement: placement.clone(),
            repository: repository.to_owned(),
            digest,
        };
        let response = self
            .route(
                holder,
                view,
                operation,
                request(Method::POST, "/", Body::empty())?,
            )
            .await?;
        if response.status() != StatusCode::NO_CONTENT {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Confirms the image holder recorded retirement before taking its submission snapshot.
    pub(super) async fn confirm_retirement_submissions(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<()> {
        let state = self
            .state
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        if state != Some(PublicationState::Retiring) {
            return Err(Error::Unavailable);
        }

        self.state.workload_submissions.wait_for_started().await;
        self.require_view(view)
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
        let (_, metadata, _) = self
            .state
            .store
            .manifest_info(repository, ManifestReference::Digest(digest))?
            .ok_or(Error::ManifestUnknown)?;

        // A replacement holder can receive retirement before the publication
        // row. Recover the key reference directly from its verified copy.
        let snapshot_key_id = self.snapshot_key_id(repository, &metadata).await?;
        self.state
            .catalog
            .retire(view, repository, digest, snapshot_key_id)
            .await
            .map_err(catalog_error)?;

        Ok(())
    }
}
