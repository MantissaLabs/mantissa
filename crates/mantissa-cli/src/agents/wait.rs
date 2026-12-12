use crate::agents::snapshot::render_agent_detail;
use crate::output;
use anyhow::Result;
use mantissa_client::config::ClientConfig;
use std::time::Duration;

/// Waits until one agent session reaches a stable non-executing state.
pub async fn wait(
    cfg: &ClientConfig,
    id: &str,
    run_id: Option<uuid::Uuid>,
    timeout: Option<Duration>,
) -> Result<()> {
    let detail = mantissa_client::agents::wait(cfg, id, run_id, timeout).await?;
    output::emit_block(format!(
        "agent wait completed:\n{}",
        render_agent_detail(&detail)?
    ));
    Ok(())
}
