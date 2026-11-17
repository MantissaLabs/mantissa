#![recursion_limit = "256"]

use anyhow::Result;

/// Dispatches isolated image work before starting the CLI runtime or loading any node state.
fn main() -> Result<std::process::ExitCode> {
    if let Some(status) = mantissa::images::run_worker_if_requested() {
        return Ok(status);
    }

    run_cli()?;

    Ok(std::process::ExitCode::SUCCESS)
}

/// Starts the ordinary CLI runtime after the private preparation entry point has been excluded.
#[tokio::main]
async fn run_cli() -> Result<()> {
    mantissa_cli::run_cli().await
}
