use crate::output;
use anyhow::Result;
use mantissa_client::config::ClientConfig;
use uuid::Uuid;

/// Queues one operator input on an existing agent session.
pub async fn submit_input(
    cfg: &ClientConfig,
    session_id: Uuid,
    input: &str,
    run_id: Option<Uuid>,
    expected_version: Option<u64>,
) -> Result<()> {
    let run_id =
        mantissa_client::agents::submit_input(cfg, session_id, input, run_id, expected_version)
            .await?;
    output::emit_line(format!(
        "queued run {run_id} for agent session {session_id}"
    ));
    Ok(())
}
