use std::collections::BTreeSet;
use std::rc::Rc;
use std::sync::Arc;

use capnp::Error;
use mantissa_protocol::registry_capnp::{
    RegistryAction, guest_install_source, guest_release, imported_image, registry_admin,
    registry_grant_spec,
};
use mantissa_registry::{Action, GrantSpec};
use uuid::Uuid;

use super::registry_cluster::{
    GuestInstallSource, ImportedImage, MAX_RETIREMENT_CHECK_IMAGES, RegistryCluster, RetiredImage,
};
use crate::images::ImageService;
use crate::store::replicated::registry_catalog::{CatalogError, GuestRelease, RegistryCatalog};

/// Exposes registry maintenance and guest approval for the active view on the local admin socket.
pub(super) struct RegistryAdmin {
    catalog: RegistryCatalog,
    cluster: Option<RegistryCluster>,
    images: Arc<ImageService>,
}

impl RegistryAdmin {
    /// Shares registry state with the OCI listener and the authenticated peer listener.
    pub(super) fn new(
        catalog: RegistryCatalog,
        cluster: Option<RegistryCluster>,
        images: Arc<ImageService>,
    ) -> Self {
        Self {
            catalog,
            cluster,
            images,
        }
    }
}

impl registry_admin::Server for RegistryAdmin {
    /// Returns a new login secret only after the verifier is saved to the local registry.
    async fn create(
        self: Rc<Self>,
        params: registry_admin::CreateParams,
        mut results: registry_admin::CreateResults,
    ) -> Result<(), Error> {
        let input = params.get()?.get_spec()?;
        let repositories = input.get_repositories()?;
        let actions = input.get_actions()?;
        if repositories.len() > 32 || actions.len() > 3 {
            return Err(Error::failed(
                "too many repositories or actions in registry grant".into(),
            ));
        }

        let spec = GrantSpec {
            repositories: repositories
                .iter()
                .map(|item| Ok(item?.to_str()?.to_owned()))
                .collect::<Result<_, Error>>()?,
            actions: actions
                .iter()
                .map(|item| item.map(read_action))
                .collect::<Result<_, _>>()?,
            expires_at: input.get_expires_at(),
        };
        let (id, secret) = self.catalog.create_grant(spec).await.map_err(rpc_error)?;

        let mut output = results.get();
        output.set_id(id.as_bytes());
        output.set_secret(secret.as_str());

        Ok(())
    }

    /// Lists only grant details that an operator needs to identify or revoke credentials.
    async fn list(
        self: Rc<Self>,
        _params: registry_admin::ListParams,
        mut results: registry_admin::ListResults,
    ) -> Result<(), Error> {
        let catalog = self.catalog.clone();
        let grants = tokio::task::spawn_blocking(move || catalog.list_grants())
            .await
            .map_err(rpc_error)?
            .map_err(rpc_error)?;
        let count = u32::try_from(grants.len()).map_err(rpc_error)?;
        let mut output = results.get().init_grants(count);
        for (index, grant) in (0..count).zip(grants) {
            let mut item = output.reborrow().get(index);
            item.set_id(grant.id.as_bytes());
            item.set_revoked(grant.revoked);
            write_spec(item.init_spec(), grant.spec);
        }

        Ok(())
    }

    /// Invalidates every access token tied to the grant, including tokens already in use by clients.
    async fn revoke(
        self: Rc<Self>,
        params: registry_admin::RevokeParams,
        mut results: registry_admin::RevokeResults,
    ) -> Result<(), Error> {
        let id = Uuid::from_slice(params.get()?.get_id()?).map_err(rpc_error)?;
        let found = self.catalog.revoke_grant(id).await.map_err(rpc_error)?;

        results.get().set_found(found);

        Ok(())
    }

    /// Checks a batch across the active view so one member cannot overlook another member's work.
    async fn check_retirement(
        self: Rc<Self>,
        params: registry_admin::CheckRetirementParams,
        mut results: registry_admin::CheckRetirementResults,
    ) -> Result<(), Error> {
        let images = read_retirement_images(params.get()?.get_images()?)?;

        let cluster = self.cluster.as_ref().ok_or_else(|| {
            Error::failed("registry peer service is unavailable on this node".into())
        })?;
        let in_use = cluster
            .check_retirement_references(images)
            .await
            .map_err(|error| {
                Error::failed(format!("image retirement check did not complete: {error}"))
            })?;

        let mut output = results.get().init_in_use(in_use.len() as u32);
        for (index, image) in (0..).zip(in_use) {
            let reference = format!("{}@{}", image.repository, image.digest);
            output.set(index, reference.as_str());
        }

        Ok(())
    }

    /// Records deletion only after all members and image holders confirm it is safe.
    async fn reclaim_retired(
        self: Rc<Self>,
        params: registry_admin::ReclaimRetiredParams,
        _results: registry_admin::ReclaimRetiredResults,
    ) -> Result<(), Error> {
        let images = read_retirement_images(params.get()?.get_images()?)?;
        let cluster = self.cluster.as_ref().ok_or_else(|| {
            Error::failed("registry peer service is unavailable on this node".into())
        })?;

        cluster
            .reclaim_retired_images(images)
            .await
            .map_err(|error| Error::failed(format!("image deletion did not complete: {error:#}")))
    }

    /// Streams an OCI archive from the administrator and returns the durable release reference.
    async fn import_image(
        self: Rc<Self>,
        params: registry_admin::ImportImageParams,
        mut results: registry_admin::ImportImageResults,
    ) -> Result<(), Error> {
        let input = params.get()?;
        let cluster = self.cluster.as_ref().ok_or_else(|| {
            Error::failed("registry peer service is unavailable on this node".into())
        })?;
        let progress = input
            .has_progress()
            .then(|| input.get_progress())
            .transpose()?;
        let imported = cluster
            .import_image(
                input.get_destination()?.to_str()?,
                input.get_source()?,
                input.get_archive_bytes(),
                progress,
            )
            .await
            .map_err(|error| Error::failed(format!("image import failed: {error:#}")))?;

        write_imported_image(results.get().init_image(), imported);

        Ok(())
    }

    /// Imports an external reference using the same publication path as a local archive.
    async fn import_upstream_image(
        self: Rc<Self>,
        params: registry_admin::ImportUpstreamImageParams,
        mut results: registry_admin::ImportUpstreamImageResults,
    ) -> Result<(), Error> {
        let input = params.get()?;
        let cluster = self.cluster.as_ref().ok_or_else(|| {
            Error::failed("registry peer service is unavailable on this node".into())
        })?;
        let progress = input
            .has_progress()
            .then(|| input.get_progress())
            .transpose()?;
        let imported = cluster
            .import_upstream_image(
                input.get_destination()?.to_str()?,
                input.get_source()?.to_str()?,
                &self.images,
                progress,
            )
            .await
            .map_err(|error| Error::failed(format!("image import failed: {error:#}")))?;
        write_imported_image(results.get().init_image(), imported);

        Ok(())
    }

    /// Lists published tag references from the local member's active catalog.
    async fn list_images(
        self: Rc<Self>,
        params: registry_admin::ListImagesParams,
        mut results: registry_admin::ListImagesResults,
    ) -> Result<(), Error> {
        let input = params.get()?;
        let repository = input.get_repository()?.to_string()?;
        let after = input.get_after()?.to_string()?;
        let cluster = self.cluster.clone().ok_or_else(|| {
            Error::failed("registry peer service is unavailable on this node".into())
        })?;

        let page = tokio::task::spawn_blocking(move || cluster.list_images(&repository, &after))
            .await
            .map_err(rpc_error)?
            .map_err(rpc_error)?;
        let mut output = results.get();
        output.set_next(page.next);
        let mut images = output.init_images(page.images.len() as u32);
        for (index, (reference, digest)) in (0..).zip(page.images) {
            let mut image = images.reborrow().get(index);
            image.set_reference(reference);
            image.set_digest(digest.to_string());
        }

        Ok(())
    }

    /// Tells the caller whether the cluster has a selected guest, no guest, or a conflict.
    async fn guest_status(
        self: Rc<Self>,
        _params: registry_admin::GuestStatusParams,
        mut results: registry_admin::GuestStatusResults,
    ) -> Result<(), Error> {
        let mut selection = results.get().init_selection();
        let registry = self
            .cluster
            .as_ref()
            .ok_or_else(|| Error::failed("managed registry is unavailable".into()))?;
        match registry.selected_guest() {
            Ok(Some(release)) => write_guest_release(selection.init_selected(), release),
            Ok(None) => selection.set_unset(()),
            Err(CatalogError::GuestConflict) => selection.set_conflict(()),
            Err(error) => return Err(rpc_error(error)),
        }

        Ok(())
    }

    /// Installs a guest from the admin socket. A supplied public key
    /// applies to this release only.
    async fn install_guest(
        self: Rc<Self>,
        params: registry_admin::InstallGuestParams,
        mut results: registry_admin::InstallGuestResults,
    ) -> Result<(), Error> {
        let input = params.get()?;
        let source = match input.get_source()?.which()? {
            guest_install_source::Reference(source) => {
                GuestInstallSource::Reference(source?.to_str()?)
            }
            guest_install_source::Archive(source) => {
                let archives = input.get_source()?;
                let companion = archives
                    .has_nvidia_archive()
                    .then(|| archives.get_nvidia_archive())
                    .transpose()?;
                GuestInstallSource::Archive {
                    standard: source?,
                    nvidia: companion,
                }
            }
        };
        let key = input.get_verification_key()?.to_string()?;
        let key = (!key.is_empty()).then_some(key);
        let registry = self
            .cluster
            .as_ref()
            .ok_or_else(|| Error::failed("managed registry is unavailable".into()))?;
        let release = registry
            .install_guest(&self.images, source, key, input.get_if_unset())
            .await
            .map_err(|error| Error::failed(format!("guest install failed: {error:#}")))?;
        write_guest_release(results.get().init_release(), release);

        Ok(())
    }
}

/// Writes the guest digest, version, and signer for the CLI and REST API.
fn write_guest_release(mut output: guest_release::Builder<'_>, release: GuestRelease) {
    output.set_reference(release.reference());
    output.set_digest(release.digest.to_string());
    output.set_version(release.version);
    output.set_kernel_version(release.kernel_version);
    output.set_signer(release.signer);
    if let Some(digest) = release.nvidia_digest {
        output.set_nvidia_digest(digest.to_string());
    }
}

/// Reports the logical reference and copies confirmed by the repository owner for any source.
fn write_imported_image(mut output: imported_image::Builder<'_>, image: ImportedImage) {
    output.set_reference(image.reference);
    output.set_digest(image.digest.to_string());
    output.set_copies(image.copies);
}

/// Reads a bounded batch of exact digests so deletion cannot act on a tag or name alone.
fn read_retirement_images(
    inputs: capnp::text_list::Reader<'_>,
) -> Result<BTreeSet<RetiredImage>, Error> {
    if inputs.is_empty() || inputs.len() as usize > MAX_RETIREMENT_CHECK_IMAGES {
        return Err(Error::failed(format!(
            "expected between 1 and {MAX_RETIREMENT_CHECK_IMAGES} images"
        )));
    }

    let mut images = BTreeSet::new();
    for input in inputs {
        let source = input?.to_str()?;
        let (repository, digest) = source.split_once('@').ok_or_else(|| {
            Error::failed("expected a registry reference in repository@digest form".into())
        })?;
        mantissa_registry::validate_repository(repository).map_err(rpc_error)?;
        images.insert(RetiredImage {
            repository: repository.to_owned(),
            digest: digest.parse().map_err(rpc_error)?,
        });
    }

    Ok(images)
}

/// Exports the saved scopes without exposing the grant's login verifier.
fn write_spec(mut output: registry_grant_spec::Builder<'_>, spec: GrantSpec) {
    output.set_expires_at(spec.expires_at);
    let mut repositories = output
        .reborrow()
        .init_repositories(spec.repositories.len() as u32);
    for (index, name) in (0..).zip(spec.repositories) {
        repositories.set(index, name.as_str());
    }

    let mut actions = output.init_actions(spec.actions.len() as u32);
    for (index, action) in (0..).zip(spec.actions) {
        let action = match action {
            Action::Pull => RegistryAction::Pull,
            Action::Push => RegistryAction::Push,
            Action::Delete => RegistryAction::Delete,
        };
        actions.set(index, action);
    }
}

/// Maps the admin API actions to the permissions applied by the OCI handlers.
fn read_action(action: RegistryAction) -> Action {
    match action {
        RegistryAction::Pull => Action::Pull,
        RegistryAction::Push => Action::Push,
        RegistryAction::Delete => Action::Delete,
    }
}

/// Reports grant validation and storage failures without including credential material.
fn rpc_error(error: impl std::fmt::Display) -> Error {
    Error::failed(error.to_string())
}
