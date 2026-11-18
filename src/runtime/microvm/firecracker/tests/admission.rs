use super::*;
use crate::server::headless::{HeadlessConfig, HeadlessNode};
use mantissa_client::{config::ClientConfig, services, tasks};

/// Exhausted host identities reject a launch before a writable disk or runtime record is created.
#[tokio::test]
async fn firecracker_runtime_limits_instances_without_leaking_private_disks() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let backend = fixture.backend().await?;
    let result = async {
        let first = backend
            .create_instance(fixture.request("first-instance").await?)
            .await?;
        let second = backend
            .create_instance(fixture.request("second-instance").await?)
            .await?;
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
                        gpu_count: 0,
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
                    metadata.boot_bundle_digest == fixture.accepted.boot_bundle_digest,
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

            let launch = verify_service_launch(&node, &fixture).await;
            let shutdown = node.shutdown().await;

            launch.and(shutdown.map_err(Into::into))
        }))
        .await;
    let cleanup = fixture.cleanup(&backend).await;

    result.and(cleanup)
}

/// Uses public deployment and inspection calls, then checks the actual replica assignment.
async fn verify_service_launch(node: &HeadlessNode, fixture: &Fixture) -> Result<()> {
    let socket = node
        .start_local_admin_socket_at(fixture._directory.path().join("services.sock"))
        .await?;
    let client = ClientConfig {
        socket: Some(socket),
        ..Default::default()
    };
    let image = fixture._registry.image();
    let manifest: services::ServiceManifest = ron::from_str(&format!(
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
    ))?;

    let deployment = services::deploy_manifest(&client, &manifest).await?;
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
    let inspection = tasks::inspect(&client, &replica_id.to_string()).await?;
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
        metadata.boot_bundle_digest,
        fixture.accepted.boot_bundle_digest
    );
    let policy = metadata.sandbox_policy.context("replica policy")?;
    assert_eq!(policy.network, RuntimeSandboxNetworkMode::Blocked);

    Ok(())
}
