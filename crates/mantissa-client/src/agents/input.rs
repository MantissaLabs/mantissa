use super::snapshot::current_session_snapshot;
use crate::config::ClientConfig;
use crate::connection;
use anyhow::{Context, Result, ensure};
use uuid::Uuid;

/// Submit one input against the observed session version. The caller can
/// reuse the run ID if the response is lost, even after the session advances.
pub async fn submit_input(
    cfg: &ClientConfig,
    session_id: Uuid,
    input: &str,
    run_id: Option<Uuid>,
    expected_version: Option<u64>,
) -> Result<Uuid> {
    let run_id = run_id.unwrap_or_else(Uuid::new_v4);
    let version = match expected_version {
        Some(version) => version,
        None => {
            current_session_snapshot(cfg, session_id)
                .await?
                .phase_version
        }
    };

    let session = connection::get_local_session(cfg).await?;
    let agents = session.get_agents_request().send().pipeline.get_agents();
    let mut request = agents.submit_input_request();
    let mut builder = request.get();
    builder.set_session_id(session_id.as_bytes());
    builder.set_run_id(run_id.as_bytes());
    builder.set_expected_version(version);
    builder.set_input(input);

    let response = request.send().promise.await.with_context(|| {
        format!("submit input for agent session {session_id}, run {run_id}, version {version}")
    })?;
    ensure!(
        response.get()?.get_run_id()? == run_id.as_bytes(),
        "unexpected agent run ID"
    );
    Ok(run_id)
}
