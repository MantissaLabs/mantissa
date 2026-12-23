//! Commands for short-lived workspaces owned by the selected daemon.

use crate::cli::SandboxesCommand;
use anyhow::{Context, Result, bail, ensure};
use mantissa_client::config::ClientConfig;
use mantissa_client::resources::WorkloadResources;
use mantissa_client::sandboxes::{self, CreateSandbox, Sandbox};
use mantissa_protocol::sandboxes_capnp::sandboxes::Client;
use std::time::Duration;
use uuid::Uuid;

/// Keep create output suitable for command substitution. Report the retry
/// key on failure so callers can recover an assignment after a lost reply.
pub(crate) async fn run(cfg: &ClientConfig, command: SandboxesCommand) -> Result<()> {
    let client = sandboxes::connect(cfg).await?;
    match command {
        SandboxesCommand::Create {
            image,
            execution_platform,
            cpu_millis,
            memory_bytes,
            gpu,
            timeout,
            request_id,
            wait,
        } => {
            ensure!(
                memory_bytes.is_multiple_of(1024 * 1024),
                "memory must be a whole number of MiB"
            );
            ensure!(
                timeout.subsec_nanos() == 0,
                "timeout must be a whole number of seconds"
            );

            let request = CreateSandbox {
                request_id: request_id.unwrap_or_else(Uuid::new_v4),
                image,
                execution_platform,
                resources: WorkloadResources {
                    cpu_millis,
                    memory_mb: memory_bytes / (1024 * 1024),
                    gpu: gpu.into(),
                },
                timeout_secs: timeout
                    .as_secs()
                    .try_into()
                    .context("timeout is too large")?,
            };

            let (sandbox, _) = sandboxes::create(&client, &request)
                .await
                .with_context(|| {
                    format!("sandbox create failed for request {}", request.request_id)
                })?;
            let id = sandbox.id;
            if wait {
                wait_ready(&client, sandbox)
                    .await
                    .with_context(|| format!("waiting for sandbox {id} failed"))?;
            }

            println!("{id}");
        }
        SandboxesCommand::List => {
            println!("ID\tSTATE\tPLATFORM\tGPU\tIMAGE\tNODE");
            let mut cursor = None;

            loop {
                let page = sandboxes::list(&client, cursor, 100).await?;
                for item in page.items {
                    println!(
                        "{}\t{}\t{}\t{}\t{}\t{}",
                        item.id,
                        item.state,
                        item.execution_platform,
                        item.resources.gpu.count,
                        item.image,
                        item.node_id
                    );
                }

                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        SandboxesCommand::Inspect { id } => {
            let item = sandboxes::inspect(&client, id).await?;
            println!("ID             {id}");
            println!("Node           {}", item.node_id);
            println!("State          {}", item.state);
            if let Some(reason) = item.reason {
                println!("Reason         {reason}");
            }

            println!("Image          {}", item.image);
            println!("Platform       {}", item.execution_platform);
            println!("CPU            {}m", item.resources.cpu_millis);
            println!("Memory         {}MiB", item.resources.memory_mb);

            if !item.resources.gpu.is_empty() {
                println!("GPUs           {}", item.resources.gpu);
            }
            if !item.gpu_device_ids.is_empty() {
                println!("GPU devices    {}", item.gpu_device_ids.join(", "));
            }

            println!("Expiry (Unix)  {}", item.expires_at);
        }
        SandboxesCommand::Terminate { id } => {
            sandboxes::terminate(&client, id).await?;
        }
        SandboxesCommand::Shell { id } => {
            crate::tasks::exec::sandbox(&client, id, vec!["/bin/sh".into()], true).await?
        }
        SandboxesCommand::Exec { id, command, tty } => {
            crate::tasks::exec::sandbox(&client, id, command, tty).await?
        }
    }

    Ok(())
}

/// Wait only for this assignment. Cancelling the wait leaves its lifetime unchanged.
async fn wait_ready(client: &Client, mut sandbox: Sandbox) -> Result<()> {
    let mut delay = Duration::from_millis(100);
    loop {
        match sandbox.state {
            "ready" => return Ok(()),
            "starting" => {}
            status => bail!(
                "sandbox is {status}. {}",
                sandbox.reason.unwrap_or_default()
            ),
        }

        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(2));
        sandbox = sandboxes::inspect(client, sandbox.id).await?;
    }
}
