//! Exercise the operator API through publication, independent turns and retirement.

use super::*;
use axum::body::Body;
use http::{Request, StatusCode};
use mantissa_registry::{Action, GrantSpec};

const REPOSITORY: &str = "snapshots/setup";
const TAG: &str = "v1";

/// A child must work with neither a parent record nor a warm application cache.
/// Retirement stops new sessions while an accepted child can still start a turn.
#[tokio::test]
async fn firecracker_agent_children_restore_a_published_disk() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let root = fixture._directory.path();
            let database = Arc::new(Database::create(root.join("agents.redb"))?);
            let store = ContentStore::open(root.join("registry"), Default::default())?;
            let backend = active.as_ref().context("Firecracker runtime")?;

            let (reviewer, reference) = with_agent_node(
                fixture,
                backend,
                database.clone(),
                &store,
                async |node, client| {
                    let setup =
                        agent_manifest(&fixture._registry.image(), "session", "write patch")?;
                    let parent = agents::run_manifest(client, &setup, Default::default()).await?;
                    let parent_id = Uuid::parse_str(&parent.session_id)?;
                    agents::wait(
                        client,
                        &parent.session_id,
                        parent.run_id,
                        Some(TURN_TIMEOUT),
                    )
                    .await?;

                    let name = format!("{REPOSITORY}:{TAG}");
                    let published =
                        agents::publish_snapshot(client, parent_id, parent.run_id, Some(&name))
                            .await?;
                    close_and_delete(client, &parent.session_id).await?;

                    let reference = published.reference;
                    check_admission(node, client, &fixture.images, &reference).await?;
                    let reviewer =
                        accept_reviewer(node, client, &fixture.images, &reference).await?;
                    exercise_local_saves(node, client, fixture, &reference).await?;

                    let digest = reference.split_once('@').context("pinned digest")?.1;
                    delete_manifest(node, digest).await?;
                    let denied = agent_manifest(&reference, "run", "child edit")?;
                    let result = agents::run_manifest(client, &denied, Default::default()).await;
                    assert!(result.is_err(), "cached disk bypassed retirement");

                    Ok((reviewer, reference))
                },
            )
            .await?;

            // Start a new daemon with the same registry but no prepared disks.
            // The child's next input can only use the digest saved at admission.
            fixture.cleanup(backend).await?;
            fixture.config.state_root = fixture._directory.path().join("cold-runtime");
            fixture.config.cache_root = fixture._directory.path().join("cold-cache");
            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("restarted Firecracker runtime")?;
            with_agent_node(fixture, backend, database, &store, async |node, client| {
                let run = agents::submit_input(client, reviewer, "child edit", None, None).await?;
                let id = reviewer.to_string();
                let detail = agents::wait(client, &id, Some(run), Some(TURN_TIMEOUT)).await?;
                assert_eq!(detail.snapshot.image, reference);
                assert_eq!(detail.snapshot.saved_run_id, None);
                assert_eq!(detail.snapshot.bound_node_id, None);

                let image = reference
                    .strip_prefix("cluster://")
                    .context("cluster image")?;
                let admin = &node.clients.cluster.registry_admin;
                let mut check = admin.check_retirement_request();
                check.get().init_images(1).set(0, image);
                let result = check.send().promise.await?;
                assert_eq!(
                    result.get()?.get_in_use()?.len(),
                    1,
                    "idle child lost its image"
                );

                close_and_delete(client, &id).await?;
                let mut reclaim = admin.reclaim_retired_request();
                reclaim.get().init_images(1).set(0, image);
                reclaim.send().promise.await?;

                Ok(())
            })
            .await
        })
        .await
}

/// Neither an ordinary workload nor an incompatible agent can import a
/// published disk. An idle child's admission reads only the metadata.
async fn check_admission(
    node: &HeadlessNode,
    client: &ClientConfig,
    images: &ImageService,
    reference: &str,
) -> Result<()> {
    let mut peer = node.clients.cluster.peer_agents.submit_request();
    {
        let mut session = peer.get().init_session();
        session.set_id(Uuid::new_v4().as_bytes());
        session.set_name("peer-child");
        session.set_image(reference);
        session.set_cpu_millis(500);
        session.set_memory_bytes(64 << 20);
        session.set_execution_platform("microvm");
        session.set_isolation_mode("sandboxed");
    }

    let denied = peer
        .send()
        .promise
        .await
        .err()
        .context("peer submitted a snapshot child")?;
    assert!(
        denied.to_string().contains("local admin session"),
        "{denied}"
    );

    // An idle child would otherwise bind permanently to a worker that
    // cannot reserve enough memory for its first input.
    let mut oversized = agent_manifest(reference, "session", "child edit")?;
    oversized.pending_input = None;
    oversized.execution.resources.memory_mb = 1 << 30;

    let denied = agents::run_manifest(client, &oversized, Default::default())
        .await
        .expect_err("bound a session that exceeds the worker's memory");
    assert!(
        format!("{denied:#}").contains("cannot bind session"),
        "{denied:#}"
    );

    let mut manifest = agent_manifest(reference, "run", "child edit")?;
    manifest.pending_input = None;
    manifest.isolation_mode = "standard".into();
    manifest.isolation_profile = None;
    let denied = agents::run_manifest(client, &manifest, Default::default()).await;
    assert!(denied.is_err(), "accepted an unsandboxed snapshot");

    manifest.isolation_mode = "sandboxed".into();
    let idle = agents::run_manifest(client, &manifest, Default::default()).await?;
    let id = Uuid::parse_str(&idle.session_id)?;
    let template = node
        .controllers
        .agents
        .list_sessions()?
        .into_iter()
        .find(|session| session.id == id)
        .context("missing idle session")?;
    let mut execution = template.execution;
    let resolved = execution
        .resolved_execution
        .as_ref()
        .context("missing accepted digest")?;
    assert!(
        images.cached_application(resolved).await?.is_none(),
        "prefetched an idle child's disk"
    );

    for platform in [ExecutionPlatform::Oci, ExecutionPlatform::MicroVm] {
        let denied = images.resolve_new(&mut execution, platform, None).await;
        assert!(
            matches!(denied, Err(ImageError::Authorization(_))),
            "ordinary {platform:?} workload accepted a snapshot"
        );
    }

    close_and_delete(client, &idle.session_id).await
}

/// Resolve a tag through the CLI. Replaying the same submission after tag
/// removal must acknowledge the original IDs without starting a second turn.
async fn accept_reviewer(
    node: &HeadlessNode,
    client: &ClientConfig,
    images: &ImageService,
    reference: &str,
) -> Result<Uuid> {
    let session = Uuid::new_v4();
    let run = Uuid::new_v4();
    let socket = client.socket.as_deref().context("agent test socket")?;
    let mut command = cli_command(socket.parent().context("test state directory")?)?;
    command.args([
        "agents",
        "submit",
        "reviewer",
        "--session-id",
        &session.to_string(),
        "--run-id",
        &run.to_string(),
        "--image",
        &format!("cluster://{REPOSITORY}:{TAG}"),
        "--execution-platform",
        "microvm",
        "--cpu",
        "500m",
        "--memory",
        "64MiB",
        "--workdir",
        "/work",
        "--allow-write",
        "--command",
        "agent-turn",
        "--input",
        "child edit",
    ]);

    let output = tokio::time::timeout(TURN_TIMEOUT, command.output()).await??;
    ensure!(
        output.status.success(),
        "CLI submit failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let id = session.to_string();
    let detail = agents::wait(client, &id, Some(run), Some(TURN_TIMEOUT)).await?;
    assert_eq!(detail.snapshot.image, reference);
    assert_eq!(detail.snapshot.saved_run_id, None);

    let runs = node.controllers.agents.list_runs(Some(session))?;
    let [accepted] = runs.as_slice() else {
        anyhow::bail!("expected exactly one reviewer run");
    };
    let resolved = accepted
        .execution
        .resolved_execution
        .as_ref()
        .context("pinned image")?;
    assert_eq!(resolved.source_reference, reference);
    assert!(images.cached_application(resolved).await?.is_some());

    delete_manifest(node, TAG).await?;
    let retry = tokio::time::timeout(TURN_TIMEOUT, command.output()).await??;
    ensure!(
        retry.status.success(),
        "CLI retry failed: {}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(node.controllers.agents.list_runs(Some(session))?.len(), 1);

    Ok(session)
}

/// A failed first turn must leave the published disk unchanged. Once a turn
/// succeeds, the next input must see this child's own edits.
async fn exercise_local_saves(
    node: &HeadlessNode,
    client: &ClientConfig,
    fixture: &Fixture,
    image: &str,
) -> Result<()> {
    let manifest = agent_manifest(image, "session", "child fail")?;
    let child = agents::run_manifest(client, &manifest, Default::default()).await?;
    let id = &child.session_id;
    let session = Uuid::parse_str(id)?;
    let failure = agents::wait(client, id, child.run_id, Some(TURN_TIMEOUT)).await;
    assert!(failure.is_err(), "child exit code was ignored");
    let detail = agents::inspect(client, id).await?;
    assert_eq!(detail.last_run().and_then(|run| run.exit_code), Some(7));
    assert_eq!(detail.snapshot.saved_run_id, None);
    assert_eq!(detail.snapshot.bound_node_id, Some(node.id));

    let edit = agents::submit_input(client, session, "child edit", None, None).await?;
    let detail = agents::wait(client, id, Some(edit), Some(TURN_TIMEOUT)).await?;
    assert_eq!(detail.snapshot.saved_run_id, Some(edit));

    let check = agents::submit_input(client, session, "check edit", None, None).await?;
    let detail = agents::wait(client, id, Some(check), Some(TURN_TIMEOUT)).await?;
    assert_eq!(detail.snapshot.saved_run_id, Some(check));

    // Simulate loss of a local save. This prompt would succeed on a fresh
    // copy of the published disk, which would silently discard the edit.
    let leases = ImageLeaseStore::new(fixture.database.clone())?;
    let saved = leases
        .list()?
        .into_iter()
        .find(|record| record.owner.workload_id == check)
        .context("missing child's saved disk")?;
    fixture
        .images
        .discard_session_disk(session, saved.owner)
        .await?;
    let lost = agents::submit_input(client, session, "child edit", None, None).await?;
    let failure = agents::wait(client, id, Some(lost), Some(TURN_TIMEOUT)).await;
    assert!(
        failure.is_err(),
        "missing save reset the child to its initial disk"
    );
    let detail = agents::inspect(client, id).await?;
    assert_eq!(detail.snapshot.saved_run_id, Some(check));
    assert_eq!(detail.last_run().and_then(|run| run.exit_code), None);

    close_and_delete(client, id).await
}

/// Wait for the controller to release the saved disk before deleting the history.
pub(super) async fn close_and_delete(client: &ClientConfig, id: &str) -> Result<()> {
    agents::close(client, id).await?;
    tokio::time::timeout(TURN_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(50));
        loop {
            poll.tick().await;
            match agents::delete(client, id).await {
                Ok(_) => return Ok(()),
                Err(error) if format!("{error:#}").contains("disk cleanup is still pending") => {}
                Err(error) => return Err(error),
            }
        }
    })
    .await?
}

/// Route both tag removal and digest retirement through the public OCI handler.
async fn delete_manifest(node: &HeadlessNode, reference: &str) -> Result<()> {
    let catalog = node.controllers.topology.registry_catalog();
    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned()].into(),
            actions: [Action::Delete].into(),
            expires_at: u64::MAX,
        })
        .await?;

    let path = format!("/v2/{REPOSITORY}/manifests/{reference}");
    let request = Request::delete(&path).body(Body::empty())?;
    let response = node.registry_request_for_test(grant, request).await?;
    assert_eq!(response.status(), StatusCode::ACCEPTED, "delete {path}");

    Ok(())
}

/// Join after both registry copies exist. The child must pull its disk
/// from a holder and keep its new save on this worker.
pub(super) async fn start_remote_child(
    holder: &HeadlessNode,
    image: &str,
    disk: mantissa_registry::Digest,
    ready: &tokio::sync::Barrier,
) -> Result<()> {
    let mut worker = Fixture::new().await?;
    worker
        .with_cleanup(async |worker, active| {
            let backend = active.as_ref().context("child runtime")?;
            let root = worker._directory.path();
            let database = Arc::new(Database::create(root.join("child.redb"))?);

            // Stay below the registry's 64 MiB placement threshold. A worker
            // can cache reads but cannot replace the offline holder.
            let limits = mantissa_registry::Limits {
                repository_bytes: 32 << 20,
                ..Default::default()
            };
            let store = ContentStore::open(root.join("registry"), limits)?;

            with_agent_node(worker, backend, database, &store, async |node, client| {
                let token = holder.current_join_token().await?;
                node.join_anchor_addr(&holder.client_addr(), &token).await?;

                tokio::time::timeout(TURN_TIMEOUT, ready.wait())
                    .await
                    .context("waiting for all snapshot workers to join")?;

                // A failed placement must not download the disk.
                let mut oversized = agent_manifest(image, "session", "child edit")?;
                oversized.execution.resources.memory_mb = 1 << 30;
                let denied = agents::run_manifest(client, &oversized, Default::default()).await;
                ensure!(denied.is_err(), "accepted an oversized child");
                assert_eq!(node.worker_reads(disk), 0);

                let session = Uuid::new_v4();
                let run = Uuid::new_v4();
                submit_rest_child(client, image, session, run).await?;

                // Replay the original submission after the child has saved its
                // own disk. A retry must keep the binding and the first run.
                let id = session.to_string();
                agents::wait(client, &id, Some(run), Some(TURN_TIMEOUT)).await?;
                submit_rest_child(client, image, session, run).await?;

                let detail = agents::inspect(client, &id).await?;
                assert_eq!(node.controllers.agents.list_runs(Some(session))?.len(), 1);
                assert_eq!(detail.snapshot.image, image);
                assert_eq!(detail.snapshot.bound_node_id, Some(node.id));
                assert_ne!(node.id, holder.id);
                assert_eq!(
                    node.worker_reads(disk),
                    1,
                    "expected one cold disk download"
                );
                assert_eq!(detail.snapshot.saved_run_id, Some(run));

                close_and_delete(client, &id).await
            })
            .await
        })
        .await
}

/// Submit an ordinary agent manifest through the authenticated REST route.
/// The child supplies its own command, input and sandbox permissions.
async fn submit_rest_child(
    client: &ClientConfig,
    image: &str,
    session: Uuid,
    run: Uuid,
) -> Result<()> {
    use http::header;
    use mantissa_rest::{client_worker::ClientWorkerHandle, server, state::AppState};
    use tower::ServiceExt;

    let token = mantissa_client::rest::show_token(client).await?;
    let worker = ClientWorkerHandle::spawn(client.clone())?;
    let app = server::router(AppState::new(worker));
    let payload = json!({
        "session_id": session,
        "run_id": run,
        "manifest": {
            "name": "remote-child",
            "execution_platform": "microvm",
            "filesystem_lifetime": "session",
            "execution": {
                "image": image,
                "command": ["agent-turn"],
                "resources": {
                    "cpu_millis": 500,
                    "memory_mb": 64
                }
            },
            "workspace": { "working_directory": "/work" },
            "tools": { "allow_write": true },
            "pending_input": "child edit"
        }
    });
    let request = Request::post("/v1/agents/sessions")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .body(Body::from(serde_json::to_vec(&payload)?))?;

    let response = app.oneshot(request).await?;
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), 16 * 1024).await?;
    ensure!(
        status == StatusCode::OK,
        "REST child submission returned {status}: {}",
        String::from_utf8_lossy(&bytes)
    );

    Ok(())
}
