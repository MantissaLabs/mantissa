use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use anyhow::Context;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::future::try_join_all;
use http::{Method, StatusCode};
use mantissa_registry::{Digest, Error, ManifestReference, Result};
use serde::{Deserialize, Serialize};

use super::transport::{PeerOperation, ReplicaPlacement};
use super::{RegistryCluster, RetiredImage, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::images::SIGNATURE_BUNDLE_MEDIA_TYPE;
use crate::store::replicated::registry_catalog::{PublicationState, RepositoryPlacement};

const HOLDER_TIMEOUT: Duration = Duration::from_secs(30);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(2);
const CLEANUP_BATCH: usize = 64;

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum DeletionPhase {
    CheckManifestReferences,
    SaveDecision,
    ConfirmReplication,
}

impl RegistryCluster {
    /// Sends the permanent deletion to a new image holder before it can serve the repository.
    pub(super) async fn copy_deletion(
        &self,
        view: ClusterViewId,
        image: RetiredImage,
        placement: &ReplicaPlacement,
        holder: uuid::Uuid,
        replicated: bool,
    ) -> Result<()> {
        let operation = PeerOperation::CopyDeletion {
            image,
            placement: placement.clone(),
            replicated,
        };
        let request = request(Method::POST, "/", Body::empty())?;

        self.send_deletion_step(holder, view, operation, request)
            .await
    }

    /// Checks saved references as one batch before asking repository owners to record deletion.
    pub(in crate::server) async fn reclaim_retired_images(
        &self,
        images: BTreeSet<RetiredImage>,
    ) -> anyhow::Result<()> {
        let view = self.state.view.active_view();
        let check = self.retirement_check_view(view, &images)?;
        let in_use = self.check_retirement_batch(view, &images, &check).await?;
        if !in_use.is_empty() {
            let references: Vec<_> = in_use
                .iter()
                .map(|image| format!("{}@{}", image.repository, image.digest))
                .collect();

            anyhow::bail!("saved references still need {}", references.join(", "));
        }

        let body = Bytes::from(serde_json::to_vec(&images)?);
        let mut first_failure = None;
        for (image, owner) in check.owners {
            let operation = PeerOperation::FinalizeRetirement {
                image: image.clone(),
                fingerprint: check.fingerprint,
            };
            let request = request(Method::POST, "/", Body::from(body.clone()))?;
            let result = self
                .send_deletion_step(owner, view, operation, request)
                .await
                .with_context(|| {
                    format!("could not reclaim {}@{}", image.repository, image.digest)
                });
            if let Err(error) = result {
                first_failure.get_or_insert(error);
            }
        }

        first_failure.map_or(Ok(()), Err)
    }

    /// Serializes the deletion decision with publication and placement changes on the repository owner.
    pub(super) async fn finalize_retirement(
        &self,
        view: ClusterViewId,
        image: RetiredImage,
        fingerprint: [u8; 32],
        body: Body,
    ) -> Result<Response> {
        let body = to_bytes(body, super::retirement_check::MAX_CHECK_BYTES)
            .await
            .map_err(io::Error::other)?;
        let batch: BTreeSet<RetiredImage> = serde_json::from_slice(&body)?;
        if !batch.contains(&image) {
            return Err(Error::Denied);
        }

        let repository = &image.repository;
        let _writer = self.writer(repository).lock().await;
        self.verify_retirement_check_view(view, &batch, fingerprint)?;
        let placement = self
            .local_placement(view, repository)?
            .ok_or(Error::Unavailable)?;
        if placement.owner != self.state.node {
            return Err(Error::Unavailable);
        }
        if self
            .state
            .catalog
            .deletion_replicated(view, repository, image.digest)
            .map_err(catalog_error)?
        {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }

        self.check_deletion_placement(view, &image, &placement)?;
        self.check_manifest_references(view, &image, &batch)?;
        self.update_deletion_holders(
            view,
            &image,
            &placement,
            DeletionPhase::CheckManifestReferences,
            &body,
        )
        .await?;
        self.verify_retirement_check_view(view, &batch, fingerprint)?;

        self.save_deletion(view, &image, false).await?;
        self.update_deletion_holders(view, &image, &placement, DeletionPhase::SaveDecision, &body)
            .await?;
        self.verify_retirement_check_view(view, &batch, fingerprint)?;

        // File cleanup can start once every image holder has saved the deletion decision.
        self.update_deletion_holders(
            view,
            &image,
            &placement,
            DeletionPhase::ConfirmReplication,
            &body,
        )
        .await?;
        self.save_deletion(view, &image, true).await?;
        self.require_view(view)?;

        Ok(StatusCode::NO_CONTENT.into_response())
    }

    /// Requires every current image holder to check or store the same deletion.
    async fn update_deletion_holders(
        &self,
        view: ClusterViewId,
        image: &RetiredImage,
        placement: &RepositoryPlacement,
        phase: DeletionPhase,
        body: &Bytes,
    ) -> Result<()> {
        let updates = self.other_holders(placement).map(|holder| async move {
            let operation = PeerOperation::RecordDeletion {
                image: image.clone(),
                placement: placement.clone(),
                phase,
            };
            let request = request(Method::POST, "/", Body::from(body.clone()))?;

            self.send_deletion_step(holder, view, operation, request)
                .await
        });
        try_join_all(updates).await?;

        Ok(())
    }

    /// Leaves a failed deletion step retryable when a peer stops responding.
    async fn send_deletion_step(
        &self,
        node: uuid::Uuid,
        view: ClusterViewId,
        operation: PeerOperation,
        request: axum::extract::Request,
    ) -> Result<()> {
        let response =
            tokio::time::timeout(HOLDER_TIMEOUT, self.route(node, view, operation, request))
                .await
                .map_err(|_| Error::Unavailable)??;
        match response.status() {
            StatusCode::NO_CONTENT => Ok(()),
            StatusCode::CONFLICT => Err(Error::ManifestReferenced),
            StatusCode::PRECONDITION_FAILED => Err(Error::SignatureSubjectRequired),
            _ => Err(Error::Unavailable),
        }
    }

    /// Accepts a deletion step only from the agreed repository owner in this view.
    pub(super) async fn record_deletion_on_holder(
        &self,
        view: ClusterViewId,
        source: uuid::Uuid,
        image: RetiredImage,
        placement: RepositoryPlacement,
        phase: DeletionPhase,
        body: Body,
    ) -> Result<Response> {
        if placement.owner != source {
            return Err(Error::Denied);
        }

        let body = to_bytes(body, super::retirement_check::MAX_CHECK_BYTES)
            .await
            .map_err(io::Error::other)?;
        let batch = serde_json::from_slice(&body)?;
        let _writer = self
            .writer(&image.repository)
            .try_lock()
            .map_err(|_| Error::Unavailable)?;
        self.check_deletion_placement(view, &image, &placement)?;
        if self
            .state
            .catalog
            .deletion_replicated(view, &image.repository, image.digest)
            .map_err(catalog_error)?
        {
            return Ok(StatusCode::NO_CONTENT.into_response());
        }

        match phase {
            DeletionPhase::CheckManifestReferences => {
                self.check_manifest_references(view, &image, &batch)?
            }
            DeletionPhase::SaveDecision => {
                self.check_manifest_references(view, &image, &batch)?;
                self.save_deletion(view, &image, false).await?;
            }
            DeletionPhase::ConfirmReplication => {
                if !self.digest_deleted(view, &image.repository, image.digest)? {
                    return Err(Error::Unavailable);
                }

                self.save_deletion(view, &image, true).await?;
            }
        }

        Ok(StatusCode::NO_CONTENT.into_response())
    }

    /// Refuses deletion if replacement or conflicting catalog rows make ownership uncertain.
    fn check_deletion_placement(
        &self,
        view: ClusterViewId,
        image: &RetiredImage,
        placement: &RepositoryPlacement,
    ) -> Result<()> {
        if !placement.holders.contains(&self.state.node) {
            return Err(Error::Unavailable);
        }
        if self.local_placement(view, &image.repository)?.as_ref() != Some(placement) {
            return Err(Error::Unavailable);
        }
        self.require_registry_ready(view)?;
        self.require_writable(view, &image.repository, placement)?;

        let state = self
            .state
            .catalog
            .publication_state(view, &image.repository, image.digest)
            .map_err(catalog_error)?;
        if !matches!(
            state,
            Some(PublicationState::Retiring | PublicationState::Deleted)
        ) {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Protects parent manifests and keeps signatures for images that can still run.
    fn check_manifest_references(
        &self,
        view: ClusterViewId,
        image: &RetiredImage,
        batch: &BTreeSet<RetiredImage>,
    ) -> Result<()> {
        if self
            .state
            .store
            .has_manifest_references(&image.repository, image.digest)?
        {
            return Err(Error::ManifestReferenced);
        }

        let (_, metadata, _) = self
            .state
            .store
            .manifest_info(&image.repository, ManifestReference::Digest(image.digest))?
            .ok_or(Error::ManifestUnknown)?;
        if metadata.artifact_type.as_deref() != Some(SIGNATURE_BUNDLE_MEDIA_TYPE) {
            return Ok(());
        }
        let Some(subject) = metadata.subject else {
            return Ok(());
        };
        let subject = RetiredImage {
            repository: image.repository.clone(),
            digest: subject.digest.parse()?,
        };
        if batch.contains(&subject) {
            return Ok(());
        }

        let state = self
            .state
            .catalog
            .publication_state(view, &subject.repository, subject.digest)
            .map_err(catalog_error)?;
        if matches!(
            state,
            Some(PublicationState::Published | PublicationState::Retiring)
        ) {
            return Err(Error::SignatureSubjectRequired);
        }

        Ok(())
    }

    /// Saves the decision before gossip can make this node's local cleanup eligible to run.
    pub(super) async fn save_deletion(
        &self,
        view: ClusterViewId,
        image: &RetiredImage,
        replicated: bool,
    ) -> Result<()> {
        self.state
            .catalog
            .record_deletion(view, &image.repository, image.digest, replicated)
            .await
            .map_err(catalog_error)
    }

    /// Reads the durable deletion record before serving or copying a repository digest.
    pub(super) fn digest_deleted(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> Result<bool> {
        self.state
            .catalog
            .digest_deleted(view, repository, digest)
            .map_err(catalog_error)
    }

    /// Resumes local deletion after restart, including on former image holders with old files.
    pub(super) async fn reclaim_deleted_files(&self) {
        let mut timer = tokio::time::interval(CLEANUP_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut after = None::<(String, Digest)>;
        loop {
            timer.tick().await;
            let view = self.state.view.active_view();
            let cluster = self.clone();
            let cursor = after.take();
            match tokio::task::spawn_blocking(move || cluster.reclaim_local_batch(view, cursor))
                .await
            {
                Ok(Ok(next)) => after = next,
                Ok(Err(error)) => tracing::debug!(%error, "registry deletion cleanup will retry"),
                Err(error) => tracing::warn!(%error, "registry deletion cleanup task failed"),
            }
        }
    }

    /// Looks at a bounded page of local links and unlinks only confirmed repository deletions.
    fn reclaim_local_batch(
        &self,
        view: ClusterViewId,
        after: Option<(String, Digest)>,
    ) -> Result<Option<(String, Digest)>> {
        let cursor = after
            .as_ref()
            .map(|(repository, digest)| (repository.as_str(), *digest));
        let batch = self.state.store.local_members(cursor, CLEANUP_BATCH)?;
        for (repository, digest) in &batch {
            if self
                .state
                .catalog
                .deletion_replicated(view, repository, *digest)
                .map_err(catalog_error)?
            {
                // The next view may use the same repository name and content store.
                self.state
                    .view
                    .while_current(view, || {
                        self.state.store.reclaim_deleted_digest(repository, *digest)
                    })
                    .ok_or(Error::Unavailable)??;
            }
        }

        Ok(batch.into_iter().last())
    }
}
