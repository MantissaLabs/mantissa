use std::collections::BTreeSet;
use std::io;
use std::time::Duration;

use anyhow::Context;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use futures::TryStreamExt;
use http::{Method, StatusCode};
use mantissa_registry::{ContentStore, Digest, Error, ManifestReference, Operation, Result};
use tokio_util::io::StreamReader;
use uuid::Uuid;

use super::transport::PeerOperation;
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{RegistryRepository, RepositoryPlacement};

const SCAN_INTERVAL: Duration = Duration::from_secs(2);
const SCAN_BATCH: usize = 4;

#[derive(Default)]
struct ScanPosition {
    repository: String,
    after_digest: Option<Digest>,
}

impl RegistryCluster {
    /// Starts a bounded inventory scan on startup and repeats it to find later disk damage.
    pub(super) async fn scrub(&self) {
        let mut timer = tokio::time::interval(SCAN_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut previous_view = self.state.view.active_view();
        let mut position = ScanPosition::default();

        loop {
            timer.tick().await;
            let view = self.state.view.active_view();
            if view != previous_view {
                previous_view = view;
                position = ScanPosition::default();
            }

            if let Err(error) = self.scrub_batch(view, &mut position).await {
                tracing::debug!(%error, "registry inventory scan will retry");
            }
        }
    }

    /// Checks one small page of local files without holding up publication in that repository.
    async fn scrub_batch(&self, view: ClusterViewId, position: &mut ScanPosition) -> Result<()> {
        if position.after_digest.is_none() {
            let next = self
                .state
                .catalog
                .next_repository_for_holder(view, self.state.node, &position.repository)
                .map_err(catalog_error)?;
            let Some(repository) = next else {
                position.repository.clear();
                return Ok(());
            };

            position.repository = repository;
        }
        let repository = &position.repository;
        let members =
            self.state
                .store
                .repository_members(repository, position.after_digest, SCAN_BATCH)?;
        position.after_digest = members
            .last()
            .copied()
            .filter(|_| members.len() == SCAN_BATCH);

        let Some(placement) = self.local_placement(view, repository)? else {
            return Ok(());
        };
        if !placement.holders.contains(&self.state.node) {
            return Ok(());
        }

        for digest in members {
            self.require_view(view)?;
            if self.digest_deleted(view, repository, digest)? {
                continue;
            }
            let verified = self.verify_stored_blob(repository, digest).await?;
            if verified {
                continue;
            }

            if !self
                .restore_from_holders(view, repository, &placement, digest)
                .await
            {
                tracing::warn!(%repository, %digest, "registry replica is damaged and no holder could restore it");
            }
        }

        Ok(())
    }

    /// Verifies stored bytes on the blocking pool so large files do not delay peer requests.
    pub(super) async fn verify_stored_blob(
        &self,
        repository: &str,
        digest: Digest,
    ) -> Result<bool> {
        let store = self.state.store.clone();
        let repository = repository.to_owned();
        tokio::task::spawn_blocking(move || store.verify_blob(&repository, digest))
            .await
            .map_err(io::Error::other)?
    }

    /// Tries the other recorded holders and accepts only a digest-verified replacement.
    pub(super) async fn restore_from_holders(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        digest: Digest,
    ) -> bool {
        for holder in self.other_holders(placement) {
            match self
                .restore_from_holder(view, repository, placement, digest, holder)
                .await
            {
                Ok(()) => return true,
                Err(error) => {
                    tracing::debug!(%error, %repository, %digest, %holder, "registry holder could not restore replica");
                }
            }
        }

        false
    }

    /// Reads a single digest from a current holder and checks it before replacing the local file.
    async fn restore_from_holder(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
        digest: Digest,
        holder: Uuid,
    ) -> Result<()> {
        let path = format!("/v2/{repository}/blobs/{digest}");
        let request = request(Method::GET, &path, Body::empty())?;
        let operation = PeerOperation::RepairRead {
            placement: placement.clone(),
        };
        let response = self.route(holder, view, operation, request).await?;
        if response.status() != StatusCode::OK {
            return Err(Error::Unavailable);
        }

        let stream = response
            .into_body()
            .into_data_stream()
            .map_err(io::Error::other);
        self.state
            .store
            .restore_blob(repository, digest, StreamReader::new(stream))
            .await
    }

    /// Serves a recovery read only when both authenticated peers still hold the repository.
    pub(super) async fn serve_repair(
        &self,
        view: ClusterViewId,
        source: Uuid,
        placement: RepositoryPlacement,
        request: Request,
    ) -> Result<Response> {
        if request.method() != Method::GET {
            return Err(Error::Denied);
        }
        let (repository, operation) = Operation::parse(&request)?;
        let Operation::Blob(digest) = operation else {
            return Err(Error::Denied);
        };
        if !placement.holders.contains(&source) {
            return Err(Error::Denied);
        }
        if !placement.holders.contains(&self.state.node) {
            return Err(Error::Denied);
        }
        if self.local_placement(view, &repository)?.as_ref() != Some(&placement) {
            return Err(Error::Unavailable);
        }
        self.require_registry_ready(view)?;
        if self.digest_deleted(view, &repository, digest)? {
            return Err(Error::BlobUnknown);
        }

        Ok(self.local(request).await)
    }
}

/// Verifies each manifest, layer, config, and active tag on its actual image holder.
pub(super) fn verify_repository(
    store: &ContentStore,
    repository: &RegistryRepository,
) -> anyhow::Result<()> {
    let mut pending: Vec<_> = repository.manifests.iter().copied().collect();
    let mut manifests = BTreeSet::new();
    let mut verified = BTreeSet::<Digest>::new();
    while let Some(digest) = pending.pop() {
        if !manifests.insert(digest) {
            continue;
        }

        let (_, metadata, _) = store
            .manifest_info(&repository.name, ManifestReference::Digest(digest))?
            .with_context(|| format!("manifest {digest} is missing"))?;
        if verified.insert(digest) {
            anyhow::ensure!(
                store.verify_blob(&repository.name, digest)?,
                "manifest {digest} is damaged"
            );
        }
        for blob in metadata.config.iter().chain(&metadata.layers) {
            let digest = blob.digest.parse()?;
            if verified.insert(digest) {
                anyhow::ensure!(
                    store.verify_blob(&repository.name, digest)?,
                    "blob {digest} is missing or damaged"
                );
            }
        }
        for child in metadata.manifests {
            pending.push(child.digest.parse()?);
        }
    }
    for (tag, digest) in &repository.tags {
        let local = store.manifest_info(&repository.name, ManifestReference::Tag(tag))?;
        anyhow::ensure!(
            local.is_some_and(|(found, _, _)| found == *digest),
            "tag {tag} does not refer to {digest}"
        );
    }

    Ok(())
}
