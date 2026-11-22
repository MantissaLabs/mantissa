use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::time::Duration;

use anyhow::Context;
use axum::body::{Body, to_bytes};
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use futures::{StreamExt, TryStreamExt, stream};
use http::{Method, StatusCode};
use mantissa_registry::{Error, Result, validate_repository};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::transport::PeerOperation;
use super::{RegistryCluster, RetiredImage, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::PublicationState;

pub(in crate::server) const MAX_RETIREMENT_CHECK_IMAGES: usize = 16;
pub(super) const MAX_CHECK_BYTES: usize = 8192;
const CONCURRENT_MEMBERS: usize = 16;
const MEMBER_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(super) enum RetirementCheckPhase {
    WaitForSubmissions,
    ReadReferences,
}

pub(super) struct RetirementCheckView {
    members: BTreeMap<Uuid, u64>,
    pub(super) fingerprint: [u8; 32],
    pub(super) owners: BTreeMap<RetiredImage, Uuid>,
}

impl RegistryCluster {
    /// Reports saved references only after every active member checks the same retirement batch.
    pub(in crate::server) async fn check_retirement_references(
        &self,
        images: BTreeSet<RetiredImage>,
    ) -> anyhow::Result<BTreeSet<RetiredImage>> {
        let view = self.state.view.active_view();
        let check = self.retirement_check_view(view, &images)?;

        self.check_retirement_batch(view, &images, &check).await
    }

    /// Drains earlier submissions everywhere before any member reads its saved references.
    pub(super) async fn check_retirement_batch(
        &self,
        view: ClusterViewId,
        images: &BTreeSet<RetiredImage>,
        check: &RetirementCheckView,
    ) -> anyhow::Result<BTreeSet<RetiredImage>> {
        let body = Bytes::from(serde_json::to_vec(&images)?);

        // A submission on one node can save its task on another. Wait everywhere first.
        self.check_members(view, check, &body, RetirementCheckPhase::WaitForSubmissions)
            .await?;
        let in_use = self
            .check_members(view, check, &body, RetirementCheckPhase::ReadReferences)
            .await?;

        self.verify_retirement_check_view(view, images, check.fingerprint)?;
        if !in_use.is_subset(images) {
            anyhow::bail!("a member returned an image outside the retirement batch");
        }

        Ok(in_use)
    }

    /// Visits all members, including those without image copies, with bounded peer requests.
    async fn check_members(
        &self,
        view: ClusterViewId,
        check: &RetirementCheckView,
        body: &Bytes,
        phase: RetirementCheckPhase,
    ) -> anyhow::Result<BTreeSet<RetiredImage>> {
        stream::iter(check.members.keys().copied())
            .map(|node| async move {
                self.check_retirement_member(view, node, check.fingerprint, body, phase)
                    .await
                    .with_context(|| {
                        format!("member {node} could not confirm the retirement check")
                    })
            })
            .buffer_unordered(CONCURRENT_MEMBERS)
            .try_fold(BTreeSet::new(), |mut found, references| async move {
                found.extend(references);
                Ok(found)
            })
            .await
    }

    /// Treats a missing member reply as an incomplete check, even if other members found no uses.
    async fn check_retirement_member(
        &self,
        view: ClusterViewId,
        node: Uuid,
        fingerprint: [u8; 32],
        body: &Bytes,
        phase: RetirementCheckPhase,
    ) -> Result<BTreeSet<RetiredImage>> {
        let operation = PeerOperation::CheckRetirementReferences { fingerprint, phase };
        let request = request(Method::POST, "/", Body::from(body.clone()))?;

        tokio::time::timeout(MEMBER_TIMEOUT, async {
            let response = self.route(node, view, operation, request).await?;
            match response.status() {
                StatusCode::NO_CONTENT
                    if matches!(phase, RetirementCheckPhase::WaitForSubmissions) =>
                {
                    Ok(BTreeSet::new())
                }
                StatusCode::OK if matches!(phase, RetirementCheckPhase::ReadReferences) => {
                    let bytes = to_bytes(response.into_body(), MAX_CHECK_BYTES)
                        .await
                        .map_err(io::Error::other)?;
                    Ok(serde_json::from_slice(&bytes)?)
                }
                _ => Err(Error::Unavailable),
            }
        })
        .await
        .map_err(|_| Error::Unavailable)?
    }

    /// Checks retirement and membership before waiting or opening the local database snapshot.
    pub(super) async fn serve_retirement_check(
        &self,
        view: ClusterViewId,
        fingerprint: [u8; 32],
        phase: RetirementCheckPhase,
        body: Body,
    ) -> Result<Response> {
        let bytes = to_bytes(body, MAX_CHECK_BYTES)
            .await
            .map_err(io::Error::other)?;
        let images = serde_json::from_slice(&bytes)?;
        self.verify_retirement_check_view(view, &images, fingerprint)?;

        let response = match phase {
            RetirementCheckPhase::WaitForSubmissions => {
                self.state.workload_submissions.wait_for_started().await;
                StatusCode::NO_CONTENT.into_response()
            }
            RetirementCheckPhase::ReadReferences => {
                let references = self.state.retirement_references.clone();
                let candidates = images.clone();
                let permit = self
                    .state
                    .retirement_scan
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| Error::Unavailable)?;
                let mut in_use = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    references.in_use(&candidates)
                })
                .await
                .map_err(io::Error::other)??;
                let guests = self
                    .state
                    .catalog
                    .guest_selection_digests(view)
                    .map_err(catalog_error)?;
                for image in &images {
                    if image.repository
                        == crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY
                        && guests.contains(&image.digest)
                    {
                        in_use.insert(image.clone());
                    }
                }

                axum::Json(in_use).into_response()
            }
        };
        self.verify_retirement_check_view(view, &images, fingerprint)?;

        Ok(response)
    }

    /// Rejects a check if a split, membership change, or image holder change alters its inputs.
    pub(super) fn verify_retirement_check_view(
        &self,
        view: ClusterViewId,
        images: &BTreeSet<RetiredImage>,
        fingerprint: [u8; 32],
    ) -> Result<()> {
        if self.retirement_check_view(view, images)?.fingerprint != fingerprint {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Identifies the active membership and placements each member must see for this batch.
    pub(super) fn retirement_check_view(
        &self,
        view: ClusterViewId,
        images: &BTreeSet<RetiredImage>,
    ) -> Result<RetirementCheckView> {
        if self.state.catalog.recovery_pending() {
            return Err(Error::Unavailable);
        }
        if images.is_empty() || images.len() > MAX_RETIREMENT_CHECK_IMAGES {
            return Err(Error::Limits);
        }
        let mut members = BTreeMap::new();
        for (node, peer) in self.active_peers(view)? {
            if !peer.readiness.is_ready() {
                return Err(Error::MemberSyncing(node));
            }

            members.insert(node, peer.membership.incarnation);
        }
        if !members.contains_key(&self.state.node) {
            return Err(Error::Unavailable);
        }

        let mut fingerprint = blake3::Hasher::new();
        fingerprint.update(&(members.len() as u64).to_be_bytes());
        for (node, incarnation) in &members {
            fingerprint.update(node.as_bytes());
            fingerprint.update(&incarnation.to_be_bytes());
        }
        let mut owners = BTreeMap::new();
        for image in images {
            validate_repository(&image.repository)?;
            let state = self
                .state
                .catalog
                .publication_state(view, &image.repository, image.digest)
                .map_err(catalog_error)?;
            if !matches!(
                state,
                Some(PublicationState::Retiring | PublicationState::Deleted)
            ) {
                return Err(Error::State("image digest is not marked for retirement"));
            }
            let placement = self
                .local_placement(view, &image.repository)?
                .ok_or(Error::Unavailable)?;
            owners.insert(image.clone(), placement.owner);

            fingerprint.update(&serde_json::to_vec(&(image, placement))?);
        }
        self.require_view(view)?;

        Ok(RetirementCheckView {
            members,
            fingerprint: *fingerprint.finalize().as_bytes(),
            owners,
        })
    }
}
