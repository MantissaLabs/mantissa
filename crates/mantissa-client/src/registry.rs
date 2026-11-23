use anyhow::Result;
use mantissa_protocol::registry_capnp::{RegistryAction, registry_admin};
use uuid::Uuid;

use crate::{config::ClientConfig, connection};

mod guest;
mod import;
pub use guest::{
    GuestRelease, GuestSelection, guest_status, install_guest, install_guest_reference,
};
pub use import::{ImageImportUpdate, ImportedImage, import_image, import_image_with_progress};
pub use mantissa_protocol::registry_capnp::ImageImportStage;

/// Names a published cluster tag and the exact image digest it resolves to.
#[derive(Debug, PartialEq, Eq)]
pub struct ListedImage {
    pub reference: String,
    pub digest: String,
}

/// Collects the active catalog's tagged images through bounded admin responses.
pub async fn list_images(
    config: &ClientConfig,
    repository: Option<&str>,
) -> Result<Vec<ListedImage>> {
    let admin = local_admin(config).await?;
    let mut images = Vec::new();
    let mut after = String::new();

    loop {
        let mut request = admin.list_images_request();
        let mut input = request.get();
        input.set_repository(repository.unwrap_or_default());
        input.set_after(after.as_str());

        let response = request.send().promise.await?;
        let output = response.get()?;
        for image in output.get_images()? {
            images.push(ListedImage {
                reference: image.get_reference()?.to_string()?,
                digest: image.get_digest()?.to_string()?,
            });
        }

        after = output.get_next()?.to_string()?;
        if after.is_empty() {
            break;
        }
    }

    Ok(images)
}

/// Provides the saved repository permissions and expiry without exposing login material.
#[derive(Debug)]
pub struct RegistryGrant {
    pub id: Uuid,
    pub repositories: Vec<String>,
    pub actions: Vec<RegistryAction>,
    pub expires_at: u64,
    pub revoked: bool,
}

/// Creates a grant over the local socket and returns the one-time login secret.
pub async fn create_grant(
    config: &ClientConfig,
    repositories: &[String],
    actions: &[RegistryAction],
    expires_at: u64,
) -> Result<(Uuid, String)> {
    let admin = local_admin(config).await?;
    let mut request = admin.create_request();
    let mut spec = request.get().init_spec();
    spec.set_expires_at(expires_at);

    let count = u32::try_from(repositories.len())?;
    let mut names = spec.reborrow().init_repositories(count);
    for (index, repository) in (0..count).zip(repositories) {
        names.set(index, repository.as_str());
    }

    let count = u32::try_from(actions.len())?;
    let mut allowed = spec.init_actions(count);
    for (index, action) in (0..count).zip(actions) {
        allowed.set(index, *action);
    }

    let response = request.send().promise.await?;
    let result = response.get()?;
    Ok((
        Uuid::from_slice(result.get_id()?)?,
        result.get_secret()?.to_string()?,
    ))
}

/// Lists grants in the local daemon's active cluster view.
pub async fn list_grants(config: &ClientConfig) -> Result<Vec<RegistryGrant>> {
    let admin = local_admin(config).await?;
    let response = admin.list_request().send().promise.await?;
    let grants = response.get()?.get_grants()?;
    let mut rows = Vec::with_capacity(grants.len() as usize);
    for grant in grants {
        let spec = grant.get_spec()?;
        let repositories = spec
            .get_repositories()?
            .iter()
            .map(|repository| Ok(repository?.to_string()?))
            .collect::<Result<Vec<_>>>()?;
        let actions = spec.get_actions()?.iter().collect::<Result<_, _>>()?;
        rows.push(RegistryGrant {
            id: Uuid::from_slice(grant.get_id()?)?,
            repositories,
            actions,
            expires_at: spec.get_expires_at(),
            revoked: grant.get_revoked(),
        });
    }

    Ok(rows)
}

/// Invalidates the grant identified in the create command and in grant listings.
pub async fn revoke_grant(config: &ClientConfig, id: Uuid) -> Result<bool> {
    let admin = local_admin(config).await?;
    let mut request = admin.revoke_request();
    request.get().set_id(id.as_bytes());

    let response = request.send().promise.await?;
    Ok(response.get()?.get_found())
}

/// Checks which retiring repository and digest pairs are still named by saved records.
pub async fn check_retirement(config: &ClientConfig, images: &[String]) -> Result<Vec<String>> {
    let admin = local_admin(config).await?;
    let mut request = admin.check_retirement_request();
    let count = u32::try_from(images.len())?;
    let mut input = request.get().init_images(count);
    for (index, image) in (0..count).zip(images) {
        input.set(index, image.as_str());
    }

    let response = request.send().promise.await?;
    response
        .get()?
        .get_in_use()?
        .iter()
        .map(|image| Ok(image?.to_string()?))
        .collect()
}

/// Confirms deletion of retired images before image holders reclaim files in the background.
pub async fn reclaim_retired(config: &ClientConfig, images: &[String]) -> Result<()> {
    let admin = local_admin(config).await?;
    let mut request = admin.reclaim_retired_request();
    let count = u32::try_from(images.len())?;
    let mut input = request.get().init_images(count);
    for (index, image) in (0..count).zip(images) {
        input.set(index, image.as_str());
    }

    request.send().promise.await?;

    Ok(())
}

/// Obtains the registry administration capability from the daemon's local Unix socket.
async fn local_admin(config: &ClientConfig) -> Result<registry_admin::Client> {
    let session = connection::get_local_session(config).await?;
    let request = session.get_registry_admin_request();

    Ok(request.send().pipeline.get_registry_admin())
}
