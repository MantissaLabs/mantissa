use super::snapshot::current_session_snapshot;
use crate::config::ClientConfig;
use crate::connection;
use anyhow::{Context, Result, ensure};
use uuid::Uuid;

/// Identifies the exact disk accepted by the registry, even after the session advances.
#[derive(Debug, serde::Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct PublishedSnapshot {
    /// Immutable cluster image reference pinned to the manifest digest.
    pub reference: String,
    /// The successful turn that produced the disk, even if a later turn failed.
    pub saved_run_id: Uuid,
    /// Number of durable holders that acknowledged publication.
    pub copies: u16,
}

/// Publish a verified save on the session's bound node. Resolve an omitted run
/// once and include it in errors so a retry can request the same disk.
pub async fn publish_snapshot(
    cfg: &ClientConfig,
    session_id: Uuid,
    saved_run_id: Option<Uuid>,
    name: Option<&str>,
) -> Result<PublishedSnapshot> {
    let run_id = match saved_run_id {
        Some(id) => id,
        None => current_session_snapshot(cfg, session_id)
            .await?
            .saved_run_id
            .context("agent session has no saved filesystem")?,
    };

    let session = connection::get_local_session(cfg).await?;
    let agents = session.get_agents_request().send().pipeline.get_agents();
    let mut request = agents.snapshot_request();
    let mut builder = request.get();
    builder.set_session_id(session_id.as_bytes());
    builder.set_saved_run_id(run_id.as_bytes());
    if let Some(name) = name {
        ensure!(!name.is_empty(), "snapshot name cannot be empty");
        builder.set_name(name);
    }

    let response = request
        .send()
        .promise
        .await
        .with_context(|| format!("publish agent session {session_id}, saved run {run_id}"))?;
    let result = response.get()?;
    ensure!(
        result.get_saved_run_id()? == run_id.as_bytes(),
        "registry confirmed a different saved run"
    );

    Ok(PublishedSnapshot {
        reference: result.get_reference()?.to_str()?.to_owned(),
        saved_run_id: run_id,
        copies: result.get_copies(),
    })
}
