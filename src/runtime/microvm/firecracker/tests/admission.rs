use super::*;
use crate::server::headless::{HeadlessConfig, HeadlessNode};
use mantissa_client::{config::ClientConfig, services, tasks};

/// Concurrent launches keep separate identities and refuse extra disks once capacity is used.
#[tokio::test]
async fn firecracker_runtime_limits_instances_without_leaking_private_disks() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let result = async {
        let first_request = fixture.request("first-instance").await?;
        let second_request = fixture.request("second-instance").await?;
        let (first, second) = tokio::join!(
            backend.create_instance(first_request),
            backend.create_instance(second_request),
        );
        let first = first?;
        let second = second?;

        let refused = backend
            .create_instance(fixture.request("exhausted-range").await?)
            .await;
        let leases =
            crate::store::local::images::ImageLeaseStore::new(fixture.database.clone())?.list()?;

        ensure!(
            refused.is_err(),
            "exhausted host identities admitted another instance"
        );
        ensure!(
            fixture.store.list()?.len() == 2 && leases.len() == 2,
            "rejected launch allocated a private disk or runtime ownership"
        );

        let (removed, repeated) = tokio::join!(
            backend.remove_instance(&first, true, false),
            backend.remove_instance(&first, true, false),
        );
        removed?;
        repeated?;
        let replacement = backend
            .create_instance(fixture.request("first-instance").await?)
            .await?;
        backend.remove_instance(&first, true, false).await?;

        ensure!(
            backend.inspect_instance(&replacement).await?.name == "first-instance",
            "late removal of an old instance removed its replacement"
        );
        backend.remove_instance(&second, true, false).await?;
        backend.remove_instance(&replacement, true, false).await?;

        Ok(())
    }
    .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Exercises image admission, policy enforcement, and the assignment returned by task inspect.
#[tokio::test]
async fn firecracker_runtime_starts_sandboxed_task_through_public_api() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let result = tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = HeadlessNode::new_with_config(HeadlessConfig {
                images: Some(fixture.images.clone()),
                runtime_set: Some(RuntimeSet::singleton(
                    "firecracker",
                    Arc::new(backend.clone()),
                )),
                ..Default::default()
            })
            .await?;

            let launch = async {
                let socket = node
                    .start_local_admin_socket_at(fixture._directory.path().join("tasks.sock"))
                    .await?;
                let client = ClientConfig {
                    socket: Some(socket),
                    ..Default::default()
                };
                let image = fixture._registry.image();
                let policy = RuntimeSandboxPolicy {
                    network: RuntimeSandboxNetworkMode::Blocked,
                    filesystem: vec![RuntimeSandboxPathRule::directory(
                        "/tmp",
                        RuntimeSandboxAccessMode::ReadWrite,
                    )],
                    ..Default::default()
                };
                let task = tasks::start(
                    &client,
                    &tasks::TaskStartOptions {
                        name: "sandboxed-task",
                        image: &image,
                        execution_platform: Some("microvm"),
                        isolation_mode: Some("sandboxed"),
                        isolation_profile: Some("firecracker-nono"),
                        sandbox_policy: Some(&policy),
                        registry_auth: None,
                        command: &["sandbox-main".into()],
                        cpu_millis: 500,
                        memory_bytes: 64 * 1024 * 1024,
                        gpu: Default::default(),
                        volumes: &[],
                    },
                )
                .await?;
                let inspection = tasks::inspect(&client, &task.id).await?;
                let spec = inspection.spec()?;
                let metadata =
                    tasks::TaskExecutionMetadata::from_spec(spec)?.context("assigned execution")?;

                ensure!(
                    spec.get_state()?.to_str()? == "running",
                    "microVM task did not start"
                );
                ensure!(
                    metadata.backend_kind.as_deref() == Some("firecracker"),
                    "unexpected runtime assignment: {metadata:?}"
                );
                ensure!(
                    metadata.image_digest.as_deref()
                        == Some(fixture.accepted.image_digest.as_str()),
                    "inspect did not report the admitted image"
                );
                ensure!(
                    metadata.boot_bundle_reference == fixture.accepted.boot_bundle_reference,
                    "inspect did not report the admitted boot bundle"
                );
                ensure!(
                    metadata.sandbox_policy == Some(policy),
                    "inspect did not report the applied sandbox policy"
                );

                let instance = format!("mantissa-{}", task.id);
                let command = ["/payload".into(), "sandbox-exec".into()];
                let exec = backend
                    .exec_instance(&instance, &command, Some(Duration::from_secs(5)))
                    .await?;

                ensure!(
                    exec.exit_code == Some(0),
                    "guest exec did not enforce the policy"
                );

                Ok::<_, anyhow::Error>(())
            }
            .await;
            let shutdown = node.shutdown().await;
            launch.and(shutdown.map_err(Into::into))
        }))
        .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// A service template must launch on a Firecracker-only node and retain its admitted artifacts.
#[tokio::test]
async fn firecracker_runtime_starts_service_through_public_api() -> Result<()> {
    with_service_node(verify_service_launch).await
}

/// A boot failure must remain visible through the public service status RPC.
#[tokio::test]
async fn firecracker_runtime_reports_service_boot_fault() -> Result<()> {
    with_service_node(verify_service_boot_fault).await
}

/// Runs a deployment against the real runtime and shuts down its test node before cleanup.
async fn with_service_node(
    verify: impl AsyncFnOnce(&HeadlessNode, &ClientConfig, &Fixture) -> Result<()>,
) -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;

    let result = tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = HeadlessNode::new_with_config(HeadlessConfig {
                images: Some(fixture.images.clone()),
                runtime_set: Some(RuntimeSet::singleton(
                    "firecracker",
                    Arc::new(backend.clone()),
                )),
                ..Default::default()
            })
            .await?;

            let launch = async {
                let socket = node
                    .start_local_admin_socket_at(fixture._directory.path().join("services.sock"))
                    .await?;
                let client = ClientConfig {
                    socket: Some(socket),
                    ..Default::default()
                };

                Box::pin(verify(&node, &client, &fixture)).await
            }
            .await;
            let shutdown = node.shutdown().await;

            launch.and(shutdown.map_err(Into::into))
        }))
        .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Exercises the same microVM service configuration in successful and failed boots.
fn service_manifest(image: &str) -> Result<services::ServiceManifest> {
    Ok(ron::from_str(&format!(
        r#"(
            name: "microvm-service",
            tasks: [(
                name: "app",
                image: "{image}",
                execution_platform: "microvm",
                isolation_mode: "sandboxed",
                isolation_profile: Some("firecracker-nono"),
                sandbox_policy: Some((
                    network: blocked,
                    filesystem: [(path: "/tmp", access: read_write)],
                )),
                command: ["sandbox-main"],
                resources: (cpu_millis: 500, memory_mb: 64),
            )],
        )"#,
    ))?)
}

/// Uses public deployment and inspection calls, then checks the actual replica assignment.
async fn verify_service_launch(
    node: &HeadlessNode,
    client: &ClientConfig,
    fixture: &Fixture,
) -> Result<()> {
    let manifest = service_manifest(&fixture._registry.image())?;
    let deployment = services::deploy_manifest(client, &manifest).await?;
    let registry = node.controllers.services.registry();
    let service = tokio::time::timeout(Duration::from_secs(60), async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        loop {
            poll.tick().await;
            let Some(service) = registry.get(deployment.service_id)? else {
                continue;
            };
            match service.status {
                crate::services::types::ServiceStatus::Running => return Ok(service),
                crate::services::types::ServiceStatus::Failed => {
                    anyhow::bail!(
                        "microVM service failed to start: {:?}",
                        service.status_detail
                    );
                }
                _ => {}
            }
        }
    })
    .await
    .context("microVM service did not reach Running")??;

    let replica_id = service
        .assigned_replica_id(0)
        .context("service replica ID")?;
    let inspection = tasks::inspect(client, &replica_id.to_string()).await?;
    let spec = inspection.spec()?;
    let metadata = tasks::TaskExecutionMetadata::from_spec(spec)?.context("replica assignment")?;

    assert_eq!(spec.get_state()?.to_str()?, "running");
    assert_eq!(spec.get_execution_platform()?.to_str()?, "microvm");
    assert_eq!(spec.get_isolation_profile()?.to_str()?, "firecracker-nono");
    assert_eq!(metadata.backend_kind.as_deref(), Some("firecracker"));
    assert_eq!(
        metadata.image_digest.as_deref(),
        Some(fixture.accepted.image_digest.as_str()),
    );
    assert_eq!(
        metadata.boot_bundle_reference,
        fixture.accepted.boot_bundle_reference
    );
    let policy = metadata.sandbox_policy.context("replica policy")?;
    assert_eq!(policy.network, RuntimeSandboxNetworkMode::Blocked);

    Ok(())
}

/// Rejects the kernel open and waits for the service API to expose the VMM's reason.
async fn verify_service_boot_fault(
    _node: &HeadlessNode,
    client: &ClientConfig,
    fixture: &Fixture,
) -> Result<()> {
    let manifest = service_manifest(&fixture._registry.image())?;
    let boot = fixture.boot().await?;
    let kernel = boot.files.directory.join("kernel");
    std::fs::set_permissions(kernel, std::fs::Permissions::from_mode(0o600))?;

    let deployment = services::deploy_manifest(client, &manifest).await?;
    let detail = tokio::time::timeout(Duration::from_secs(30), async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));

        loop {
            poll.tick().await;
            let inspection = services::inspect(client, &deployment.service_id.to_string()).await?;
            let spec = inspection.snapshot()?.get_service()?;
            let detail = spec.get_status_detail()?.to_str()?;

            if !detail.is_empty() {
                return Ok::<_, anyhow::Error>(detail.to_owned());
            }
        }
    })
    .await
    .context("service status did not report the boot failure")??;

    ensure!(
        detail.contains("/boot-source"),
        "missing boot operation in {detail}"
    );
    ensure!(
        detail.contains("Permission denied"),
        "missing VMM cause in {detail}"
    );

    Ok(())
}
