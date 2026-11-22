use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use mantissa_client::{config::ClientConfig, registry};
use mantissa_protocol::registry_capnp::RegistryAction;

use crate::cli::{RegistryTokenAction, RegistryTokenCommand};

/// Prints the cluster's saved reference check for each requested retiring image.
pub(crate) async fn check_retirement(config: &ClientConfig, images: &[String]) -> Result<()> {
    let in_use = registry::check_retirement(config, images).await?;
    for image in images {
        let status = if in_use.contains(image) {
            "in use"
        } else {
            "no saved reference found"
        };
        println!("{image}\t{status}");
    }

    Ok(())
}

/// Confirms that deletion is durable so operators know when image holders can reclaim files.
pub(crate) async fn reclaim_retired(config: &ClientConfig, images: &[String]) -> Result<()> {
    registry::reclaim_retired(config, images).await?;
    for image in images {
        println!("{image}\tdeletion confirmed");
    }

    Ok(())
}

/// Manages external OCI publisher and puller credentials through the local admin socket.
pub(crate) async fn token(config: &ClientConfig, command: RegistryTokenCommand) -> Result<()> {
    match command {
        RegistryTokenCommand::Create {
            repository,
            action,
            expires_in,
        } => {
            let expires_at = SystemTime::now()
                .duration_since(UNIX_EPOCH)?
                .as_secs()
                .checked_add(expires_in)
                .context("registry grant expiry is out of range")?;
            let actions = action.into_iter().map(wire_action).collect::<Vec<_>>();
            let (id, secret) =
                registry::create_grant(config, &repository, &actions, expires_at).await?;

            println!("{secret}");
            eprintln!("Registry grant ID {id}");
        }
        RegistryTokenCommand::List => {
            let grants = registry::list_grants(config).await?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();

            println!("ID\tSTATUS\tEXPIRES (UNIX SECONDS)\tACTIONS\tREPOSITORIES");
            for grant in grants {
                let status = if grant.revoked {
                    "revoked"
                } else if grant.expires_at <= now {
                    "expired"
                } else {
                    "active"
                };
                let id = grant.id;
                let expires = grant.expires_at;
                let repositories = grant.repositories.join(",");
                let actions = grant
                    .actions
                    .into_iter()
                    .map(action_name)
                    .collect::<Vec<_>>()
                    .join(",");
                println!("{id}\t{status}\t{expires}\t{actions}\t{repositories}");
            }
        }
        RegistryTokenCommand::Revoke { id } => {
            if !registry::revoke_grant(config, id).await? {
                bail!("registry grant {id} was not found in the active view");
            }

            println!("Revoked registry grant {id}");
        }
    }

    Ok(())
}

/// Converts CLI action names to the local admin protocol's permission values.
fn wire_action(action: RegistryTokenAction) -> RegistryAction {
    match action {
        RegistryTokenAction::Pull => RegistryAction::Pull,
        RegistryTokenAction::Push => RegistryAction::Push,
        RegistryTokenAction::Delete => RegistryAction::Delete,
    }
}

/// Prints permission names in the same form the create command accepts.
fn action_name(action: RegistryAction) -> &'static str {
    match action {
        RegistryAction::Pull => "pull",
        RegistryAction::Push => "push",
        RegistryAction::Delete => "delete",
    }
}
/// Displays the image identity and confirmed copies returned by the registry owner.
pub(crate) async fn import_image(
    config: &ClientConfig,
    source: &Path,
    destination: &str,
) -> Result<()> {
    let image = registry::import_image(config, source, destination).await?;
    crate::output::emit_line(image.reference);
    crate::output::emit_line(format!("Digest {}", image.digest));
    crate::output::emit_line(format!("Durable copies {}", image.copies));

    Ok(())
}

/// Installs a verified guest or displays the default selected for new microVM workloads.
pub(crate) async fn guest(config: &ClientConfig, command: crate::cli::GuestCommand) -> Result<()> {
    use crate::cli::GuestCommand;
    use registry::GuestSelection;

    match command {
        GuestCommand::Install {
            source,
            verify_with,
            if_unset,
        } => {
            let key = match verify_with {
                Some(path) => {
                    use tokio::io::AsyncReadExt;
                    let mut file = tokio::fs::File::open(&path).await?.take(8193);
                    let mut key = String::new();
                    file.read_to_string(&mut key).await?;
                    anyhow::ensure!(
                        key.len() <= 8192 && !key.is_empty(),
                        "invalid guest verification key size"
                    );
                    Some(key)
                }
                None => None,
            };
            let release =
                registry::install_guest(config, &source, key.as_deref(), if_unset).await?;
            show_guest(release);
        }
        GuestCommand::Status => match registry::guest_status(config).await? {
            GuestSelection::Unset => crate::output::emit_line("No Firecracker guest selected"),
            GuestSelection::Conflict => crate::output::emit_line(
                "Conflicting guest selections. Run mantissa guest install to choose one",
            ),
            GuestSelection::Selected(release) => show_guest(release),
        },
    }

    Ok(())
}

/// Displays the guest reference, kernel version, and approved signer.
fn show_guest(release: registry::GuestRelease) {
    crate::output::emit_line(release.reference);
    crate::output::emit_line(format!("Guest {}", release.version));
    crate::output::emit_line(format!("Kernel {}", release.kernel_version));
    crate::output::emit_line(format!("Signer {}", release.signer));
}
