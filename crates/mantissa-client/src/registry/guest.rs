use std::path::Path;

use anyhow::{Context, Result, ensure};
use mantissa_protocol::registry_capnp::{guest_release, guest_selection, registry_admin};
use serde::{Deserialize, Serialize};

use super::{import::archive_source, local_admin};
use crate::config::ClientConfig;

/// The exact guest identity approved by the cluster for new microVM submissions.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct GuestRelease {
    pub reference: String,
    pub digest: String,
    pub nvidia_digest: Option<String>,
    pub version: String,
    pub kernel_version: String,
    pub signer: String,
}

/// Explicitly represents a missing or conflicting guest selection for CLI and REST callers.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "status", content = "release", rename_all = "snake_case")]
pub enum GuestSelection {
    Unset,
    Selected(GuestRelease),
    Conflict,
}

/// Asks the local daemon which guest is selected for new microVM workloads.
pub async fn guest_status(config: &ClientConfig) -> Result<GuestSelection> {
    let admin = local_admin(config).await?;
    let response = admin.guest_status_request().send().promise.await?;
    let selection = response.get()?.get_selection()?;
    let selected = match selection.which()? {
        guest_selection::Unset(()) => GuestSelection::Unset,
        guest_selection::Selected(release) => GuestSelection::Selected(read_release(release?)?),
        guest_selection::Conflict(()) => GuestSelection::Conflict,
    };

    Ok(selected)
}

/// Sends an offline guest archive or a registry reference to the local
/// daemon for verification and installation.
pub async fn install_guest(
    config: &ClientConfig,
    source: &Path,
    verification_key: Option<&str>,
    if_unset: bool,
) -> Result<GuestRelease> {
    let metadata = match tokio::fs::symlink_metadata(source).await {
        Ok(metadata) => metadata,
        Err(error)
            if error.kind() == std::io::ErrorKind::NotFound
                && !super::import::is_explicit_local_path(source) =>
        {
            let source = source.to_str().context("guest reference must be UTF-8")?;
            return install_guest_reference(config, source, verification_key, if_unset).await;
        }
        Err(error) => {
            return Err(error).with_context(|| format!("open guest archive {}", source.display()));
        }
    };
    ensure!(
        metadata.is_file(),
        "guest install requires a regular OCI archive file"
    );
    let file = tokio::fs::File::open(source).await?;
    let admin = local_admin(config).await?;
    let mut request = admin.install_guest_request();
    let mut input = request.get();
    input.set_if_unset(if_unset);
    input.set_verification_key(verification_key.unwrap_or_default());
    let mut archives = input.init_source();
    archives.set_archive(archive_source(file));

    // Official offline releases keep both signed archives in the same directory.
    // The daemon requests the second stream only for a signed companion digest.
    if source
        .file_name()
        .is_some_and(|name| name == "guest.oci.tar")
    {
        let path = source.with_file_name("guest-nvidia.oci.tar");
        match tokio::fs::symlink_metadata(&path).await {
            Ok(metadata) => {
                ensure!(
                    metadata.is_file(),
                    "NVIDIA guest archive must be a regular file"
                );
                let file = tokio::fs::File::open(path).await?;
                archives.set_nvidia_archive(archive_source(file));
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }

    send_install(request).await
}

/// Installs an OCI digest or release version using the same approval path as streamed archives.
pub async fn install_guest_reference(
    config: &ClientConfig,
    source: &str,
    verification_key: Option<&str>,
    if_unset: bool,
) -> Result<GuestRelease> {
    let admin = local_admin(config).await?;
    let mut request = admin.install_guest_request();
    let mut input = request.get();
    input.set_if_unset(if_unset);
    input.set_verification_key(verification_key.unwrap_or_default());
    input.init_source().set_reference(source);

    send_install(request).await
}

/// Waits for durable approval before returning the release selected by the install request.
async fn send_install(
    request: capnp::capability::Request<
        registry_admin::install_guest_params::Owned,
        registry_admin::install_guest_results::Owned,
    >,
) -> Result<GuestRelease> {
    let response = request.send().promise.await?;

    read_release(response.get()?.get_release()?)
}

/// Decodes the guest version, digest, and signer shown in the CLI and REST API.
fn read_release(release: guest_release::Reader<'_>) -> Result<GuestRelease> {
    let nvidia = release.get_nvidia_digest()?.to_str()?;
    Ok(GuestRelease {
        nvidia_digest: (!nvidia.is_empty()).then(|| nvidia.to_owned()),
        reference: release.get_reference()?.to_string()?,
        digest: release.get_digest()?.to_string()?,
        version: release.get_version()?.to_string()?,
        kernel_version: release.get_kernel_version()?.to_string()?,
        signer: release.get_signer()?.to_string()?,
    })
}
