use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode, header};
use mantissa_client::{config::ClientConfig, jobs, rest};
use mantissa_net::noise::NoiseKeys;
use mantissa_rest::{client_worker::ClientWorkerHandle, server, state::AppState};
use tokio::task::LocalSet;
use tower::ServiceExt;

use super::*;
use crate::jobs::types::JobStatus;
use crate::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode};

const STARTUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Sends the policy file through the raw job command and checks enforcement after restart.
#[tokio::test]
async fn firecracker_job_cli_preserves_sandbox_policy() -> Result<()> {
    verify_sandboxed_job(submit_cli_job).await
}

/// Sends the shared manifest through REST and checks enforcement after restart.
#[tokio::test]
async fn firecracker_job_rest_preserves_sandbox_policy() -> Result<()> {
    verify_sandboxed_job(submit_rest_job).await
}

/// Run commands through the public CLI against a signed guest with a nonempty
/// image entrypoint. The second command must see the first command's private file.
#[tokio::test]
async fn firecracker_standalone_sandbox_preserves_files_and_policy() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("runtime backend")?;
            let root = fixture._directory.path();
            let (database, keys, config) = sandbox_node_config(fixture, backend)?;

            LocalSet::new()
                .run_until(Box::pin(async {
                    let node = start_sandbox_node(fixture, database, keys, config).await?;
                    let result: Result<()> = async {
                        node.start_local_admin_socket_at(root.join("mantissa.sock"))
                            .await?;
                        let id = sandbox_command(
                            root,
                            &[
                                "create",
                                "--image",
                                &fixture._registry.image(),
                                "--execution-platform",
                                "microvm",
                                "--cpu",
                                "500m",
                                "--memory",
                                "64MiB",
                                "--wait",
                            ],
                        )
                        .await?;
                        let id = id.trim();

                        sandbox_command(root, &["exec", id, "--", "/payload", "sandbox-exec"])
                            .await?;
                        sandbox_command(root, &["exec", id, "--", "/payload", "sandbox-read"])
                            .await?;
                        let output = sandbox_command(
                            root,
                            &[
                                "exec",
                                "--tty",
                                id,
                                "--",
                                "/payload",
                                "sandbox-terminal-exec",
                            ],
                        )
                        .await?;
                        ensure!(
                            output.trim() == "received 0 bytes",
                            "unexpected terminal output {output:?}"
                        );

                        sandbox_command(root, &["terminate", id]).await?;

                        Ok(())
                    }
                    .await;
                    let shutdown = node.shutdown().await;

                    result.and(shutdown.map_err(Into::into))
                }))
                .await
        })
        .await
}

/// Bound each CLI call so a missing readiness signal fails with a useful diagnostic.
async fn sandbox_command(state: &std::path::Path, args: &[&str]) -> Result<String> {
    let output = tokio::time::timeout(
        STARTUP_TIMEOUT,
        cli_command(state)?.arg("sbx").args(args).output(),
    )
    .await
    .context("sandbox command timed out")??;
    ensure!(
        output.status.success(),
        "sandbox {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    Ok(String::from_utf8(output.stdout)?)
}

/// Reopens the job store and checks the accepted policy against its live attempt.
async fn verify_sandboxed_job(
    submit: impl AsyncFnOnce(&ClientConfig, &str, &RuntimeSandboxPolicy) -> Result<Uuid>,
) -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("runtime backend")?;
            let root = fixture._directory.path();
            let (database, keys, config) = sandbox_node_config(fixture, backend)?;
            let policy = RuntimeSandboxPolicy {
                network: RuntimeSandboxNetworkMode::Blocked,
                filesystem: vec![RuntimeSandboxPathRule::directory(
                    "/tmp",
                    RuntimeSandboxAccessMode::ReadWrite,
                )],
                ..Default::default()
            };

            let (job_id, workload_id) = LocalSet::new()
                .run_until(Box::pin(async {
                    let node =
                        start_sandbox_node(fixture, database.clone(), keys.clone(), config.clone())
                            .await?;
                    let result = async {
                        let socket = node
                            .start_local_admin_socket_at(root.join("mantissa.sock"))
                            .await?;
                        let client = ClientConfig {
                            socket: Some(socket),
                            ..Default::default()
                        };
                        let image = fixture._registry.image();
                        let job_id = Box::pin(submit(&client, &image, &policy)).await?;
                        let workload_id = wait_for_job_attempt(&node, job_id).await?;

                        Ok::<_, anyhow::Error>((job_id, workload_id))
                    }
                    .await;
                    let shutdown = node.shutdown().await;

                    let attempt = result?;
                    shutdown?;
                    Ok::<_, anyhow::Error>(attempt)
                }))
                .await?;

            LocalSet::new()
                .run_until(Box::pin(async {
                    let node = start_sandbox_node(fixture, database, keys, config).await?;
                    let result =
                        check_reopened_job(&node, backend, job_id, workload_id, &policy).await;
                    let shutdown = node.shutdown().await;

                    result.and(shutdown.map_err(Into::into))
                }))
                .await
        })
        .await
}

/// Keep the same worker identity and verified image store for sandbox and job tests.
fn sandbox_node_config(
    fixture: &Fixture,
    backend: &FirecrackerRuntimeBackend,
) -> Result<(Arc<Database>, HeadlessKeys, HeadlessConfig)> {
    let root = fixture._directory.path();
    let database = Arc::new(Database::create(root.join("daemon.redb"))?);
    let keys = HeadlessKeys::new(
        Arc::new(NoiseKeys::from_private_bytes([0x21; 32])),
        ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]),
    );
    let config = HeadlessConfig {
        images: Some(fixture.images.clone()),
        runtime_set: Some(RuntimeSet::singleton(
            "firecracker",
            Arc::new(backend.clone()),
        )),
        local_volume_root: Some(root.join("volumes")),
        ..Default::default()
    };

    Ok((database, keys, config))
}

/// Boots the original or restored controller with the same node identity and runtime.
async fn start_sandbox_node(
    fixture: &Fixture,
    database: Arc<Database>,
    keys: HeadlessKeys,
    config: HeadlessConfig,
) -> Result<Box<HeadlessNode>> {
    HeadlessNode::new_with(database, fixture.node_id, keys, config)
        .await
        .map_err(|error| anyhow::anyhow!("start sandbox test node: {error}"))
}

/// Starts the packaged CLI so the test exercises the policy flag and RON decoding.
async fn submit_cli_job(
    client: &ClientConfig,
    image: &str,
    policy: &RuntimeSandboxPolicy,
) -> Result<Uuid> {
    let socket = client.socket.as_deref().context("job test socket")?;
    let state = socket.parent().context("job test state directory")?;
    let policy_path = state.join("job-policy.ron");
    std::fs::write(&policy_path, policy.encode_env_value()?)?;

    let name = "cli-sandboxed-job";
    let mut command = cli_command(state)?;
    command
        .args([
            "jobs",
            "run",
            name,
            "--image",
            image,
            "--execution-platform",
            "microvm",
            "--isolation-mode",
            "sandboxed",
            "--isolation-profile",
            "firecracker-nono",
            "--command",
            "sandbox-main",
            "--cpu",
            "500m",
            "--memory",
            "64MiB",
        ])
        .arg("--sandbox-policy")
        .arg(policy_path);

    let output = tokio::time::timeout(STARTUP_TIMEOUT, command.output())
        .await
        .context("CLI job submission did not finish")??;

    ensure!(
        output.status.success(),
        "submit CLI job: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let job = jobs::list(client)
        .await?
        .into_iter()
        .find(|job| job.name == name);

    Ok(job.context("job submitted by the CLI")?.id)
}

/// Uses the REST route to pass the shared job execution policy to the daemon.
async fn submit_rest_job(
    client: &ClientConfig,
    image: &str,
    policy: &RuntimeSandboxPolicy,
) -> Result<Uuid> {
    let token = rest::show_token(client).await?;
    let worker = ClientWorkerHandle::spawn(client.clone())?;
    let app = server::router(AppState::new(worker));
    let payload = json!({
        "manifest": {
            "name": "rest-sandboxed-job",
            "execution_platform": "microvm",
            "isolation_mode": "sandboxed",
            "isolation_profile": "firecracker-nono",
            "execution": {
                "image": image,
                "command": ["sandbox-main"],
                "resources": {
                    "cpu_millis": 500,
                    "memory_mb": 64,
                },
                "sandbox_policy": policy,
            },
        },
    });
    let request = Request::post("/v1/jobs")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(serde_json::to_vec(&payload)?))?;

    let response = app.oneshot(request).await?;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024).await?;

    ensure!(
        status == StatusCode::OK,
        "submit REST job returned {status}: {}",
        String::from_utf8_lossy(&bytes)
    );
    let job: serde_json::Value = serde_json::from_slice(&bytes)?;
    let id = job["id"].as_str().context("REST job ID")?;

    Ok(Uuid::parse_str(id)?)
}

/// Waits for the controller to record a launched attempt before restarting its store.
async fn wait_for_job_attempt(node: &HeadlessNode, job_id: Uuid) -> Result<Uuid> {
    tokio::time::timeout(STARTUP_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));

        loop {
            poll.tick().await;
            let job = node
                .controllers
                .jobs
                .inspect_job(job_id)?
                .context("submitted job")?;
            ensure!(
                !job.is_terminal(),
                "job ended before its attempt started: {:?}",
                job.status_detail
            );

            if job.status == JobStatus::Running {
                return job.active_workload_id.context("running job attempt");
            }
        }
    })
    .await
    .context("sandboxed job did not launch")?
}

/// Confirms that the reopened job and workload use the same policy enforced by guest exec.
async fn check_reopened_job(
    node: &HeadlessNode,
    backend: &FirecrackerRuntimeBackend,
    job_id: Uuid,
    workload_id: Uuid,
    policy: &RuntimeSandboxPolicy,
) -> Result<()> {
    let job = node
        .controllers
        .jobs
        .inspect_job(job_id)?
        .context("reopened job")?;
    let workload = node
        .controllers
        .workloads
        .inspect_workload(workload_id)
        .await?;

    ensure!(
        job.active_workload_id == Some(workload_id),
        "reopened job lost its live attempt"
    );
    ensure!(
        job.execution.sandbox_policy.as_ref() == Some(policy),
        "reopened job lost its policy"
    );
    ensure!(
        workload.sandbox_policy.as_ref() == Some(policy),
        "attempt lost its policy"
    );
    ensure!(
        workload.isolation_mode == IsolationMode::Sandboxed,
        "attempt lost its isolation mode"
    );

    let command = ["/payload".into(), "sandbox-exec".into()];
    let name = format!("mantissa-{workload_id}");
    let exec = backend
        .exec_instance(&name, &command, Some(Duration::from_secs(5)))
        .await?;

    ensure!(
        exec.exit_code == Some(0),
        "guest exec did not enforce the job policy"
    );

    Ok(())
}
