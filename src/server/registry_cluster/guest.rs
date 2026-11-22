use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use axum::response::{IntoResponse, Response};
use http::{Method, StatusCode};
use mantissa_protocol::registry_capnp::image_import_source;
use mantissa_registry::{Digest, Error, ManifestReference};

use super::placement::Lookup;
use super::transport::PeerOperation;
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::images::ImageService;
use crate::images::reference::ManagedReference;
use crate::store::replicated::registry_catalog::{
    CatalogError, GuestRelease, MANAGED_GUEST_REPOSITORY, RepositoryPlacement,
};

const APPROVAL_TIMEOUT: Duration = Duration::from_secs(30);

/// Sources the admin API accepts for a guest installation.
pub(in crate::server) enum GuestInstallSource<'a> {
    Archive(image_import_source::Client),
    Reference(&'a str),
}

impl RegistryCluster {
    /// Gets the selected guest for the admin status command. A recovering
    /// member cannot report a selection until its catalog has caught up.
    pub(crate) fn selected_guest(&self) -> Result<Option<GuestRelease>, CatalogError> {
        if self.state.catalog.recovery_pending() {
            return Err(CatalogError::Recovering);
        }

        self.state.catalog.selected_guest_in_active_view()
    }

    /// Looks up the signer approved for a workload's saved guest digest.
    /// This works even after a different guest has been selected.
    pub(crate) fn approved_guest(
        &self,
        digest: Digest,
    ) -> Result<Option<GuestRelease>, CatalogError> {
        if self.state.catalog.recovery_pending() {
            return Err(CatalogError::Recovering);
        }

        self.state.catalog.guest_approval_in_active_view(digest)
    }

    /// Verifies and selects a guest for new microVM workloads. Waits for its
    /// image holders to save both the approval and the selected digest.
    pub(in crate::server) async fn install_guest(
        &self,
        images: &ImageService,
        source: GuestInstallSource<'_>,
        verification_key: Option<String>,
        if_unset: bool,
    ) -> Result<GuestRelease> {
        let view = self.state.view.active_view();
        self.require_registry_ready(view)?;
        if if_unset && let Some(existing) = self.selected_guest()? {
            let placement = self.find_guest_repository_placement(view).await?;
            self.wait_for_guest_holder_confirmation(view, &placement, existing.digest, true)
                .await?;
            return Ok(existing);
        }
        if let Some(key) = &verification_key {
            ensure!(key.len() <= 8192, "guest public key exceeds its byte limit");
        }

        let (reference, expected_version) =
            self.prepare_guest_for_verification(images, source).await?;
        self.require_view(view)?;
        let _submission = self.state.workload_submissions.begin();
        let release = images
            .verify_guest_release(&reference, verification_key)
            .await?;
        if let Some(expected) = expected_version {
            ensure!(
                release.version == expected,
                "signed guest version {} does not match {expected}",
                release.version
            );
        }

        let _mutation = self.registry_mutation(view)?;
        let placement = self.find_guest_repository_placement(view).await?;
        self.require_view(view)?;
        self.state
            .catalog
            .record_guest_release(view, release.clone())
            .await?;

        // Make the approval available on each image holder before selecting the guest.
        self.wait_for_guest_holder_confirmation(view, &placement, release.digest, false)
            .await?;

        self.state
            .catalog
            .select_guest(view, release.digest, !if_unset)
            .await?;
        let selected = self
            .state
            .catalog
            .guest_selection(view)?
            .context("guest selection is unavailable")?;
        self.wait_for_guest_holder_confirmation(view, &placement, selected.digest, true)
            .await?;
        ensure!(
            self.find_guest_repository_placement(view).await? == placement,
            "guest image holders changed during approval. Retry guest install"
        );

        Ok(selected)
    }

    /// Finds the image holders for `mantissa/guest` so installation can
    /// ask each of them to confirm the saved guest and its approval.
    async fn find_guest_repository_placement(
        &self,
        view: ClusterViewId,
    ) -> Result<RepositoryPlacement> {
        match self.find_placement(view, MANAGED_GUEST_REPOSITORY).await? {
            Lookup::Found(placement) => Ok(placement),
            _ => anyhow::bail!("guest image holders are unavailable"),
        }
    }

    /// Makes the requested guest available in `mantissa/guest` for verification.
    /// Reuses an existing digest in that repository without copying its files.
    async fn prepare_guest_for_verification(
        &self,
        images: &ImageService,
        source: GuestInstallSource<'_>,
    ) -> Result<(String, Option<String>)> {
        let source = match source {
            GuestInstallSource::Archive(archive) => {
                let image = self.import_guest_archive(archive).await?;
                return Ok((image.reference, None));
            }
            GuestInstallSource::Reference(source) => source,
        };
        if let Some(reference) = ManagedReference::parse(source)? {
            let digest = reference.digest()?;
            if reference.repository == MANAGED_GUEST_REPOSITORY {
                return Ok((reference.pin(digest), None));
            }
        }

        let (session, expected_version) = images.open_guest_import_session(source).await?;
        let image = self.import_guest_from_registry(session).await?;

        Ok((image.reference, expected_version))
    }

    /// Waits for each image holder to report it has the guest and its approval.
    /// After selection, also waits for each holder to report the selected digest.
    async fn wait_for_guest_holder_confirmation(
        &self,
        view: ClusterViewId,
        placement: &RepositoryPlacement,
        digest: Digest,
        require_selection: bool,
    ) -> Result<()> {
        let check = async {
            loop {
                let mut confirmed = true;
                for &holder in &placement.holders {
                    let operation = PeerOperation::ConfirmGuest {
                        digest,
                        selected: require_selection,
                    };
                    let request = request(Method::POST, "/", Body::empty())?;
                    let response = self.route(holder, view, operation, request).await?;
                    if response.status() != StatusCode::NO_CONTENT {
                        confirmed = false;
                    }
                }
                if confirmed {
                    return Ok::<_, anyhow::Error>(());
                }

                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(APPROVAL_TIMEOUT, check)
            .await
            .context("guest approval did not reach all image holders")??;

        Ok(())
    }

    /// Checks this image holder has the guest manifest and its approval.
    /// The final install check also requires this holder to see the selection.
    pub(super) fn confirm_guest(
        &self,
        view: ClusterViewId,
        digest: Digest,
        require_selection: bool,
    ) -> mantissa_registry::Result<Response> {
        self.require_registry_ready(view)?;
        let placement = self
            .local_placement(view, MANAGED_GUEST_REPOSITORY)?
            .ok_or(Error::Unavailable)?;
        if !placement.holders.contains(&self.state.node) {
            return Err(Error::Unavailable);
        }
        let manifest = self
            .state
            .store
            .manifest_info(MANAGED_GUEST_REPOSITORY, ManifestReference::Digest(digest))?;
        if manifest.is_none() {
            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
        }
        let Some(release) = self
            .state
            .catalog
            .guest_release(view, digest)
            .map_err(catalog_error)?
        else {
            return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
        };
        if require_selection {
            let choice = self
                .state
                .catalog
                .guest_selection(view)
                .map_err(catalog_error)?;
            if choice.as_ref() != Some(&release) {
                return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());
            }
        }

        Ok(StatusCode::NO_CONTENT.into_response())
    }
}
