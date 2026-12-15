//! Exercise private saves alongside real guest drives on a three-node storage group.

use super::*;
use crate::config::ReplicatedVolumeConfig;
use mantissa_client::agents::snapshot::AgentRunStatusView;
use mantissa_client::jobs::manifest::VolumeMount;
use mantissa_volume::catalog::{ReplicaCatalog, ReplicaKey};
use std::net::TcpListener;
use std::path::Path;

/// A separate storage consumer can change a mounted file while a session
/// is idle. No child should inherit the parent's drive or writer grant.
#[tokio::test]
async fn firecracker_agent_restores_with_replicated_workspace() -> Result<()> {
    if !enabled() || std::env::var_os("MANTISSA_RUN_REPLICATED_VOLUME_TESTS").is_none() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let (catalog, repo) = LocalSet::new().run_until(run_cluster(&fixture)).await?;

    // Read the committed record after shutdown. The local guest claim
    // must be gone while the pending fence still blocks a new writer.
    let saved = catalog.attachment(repo)?.context("missing detach retry")?;
    assert!(saved.is_detaching(), "writer fence retry was lost");
    assert!(
        saved.guest().is_none(),
        "stopped guest still owns the drive"
    );

    Ok(())
}

/// Stop the worker first while it can still release writers through the
/// other replicas. A failed assertion must also clean up the host cgroup.
async fn run_cluster(fixture: &Fixture) -> Result<(ReplicaCatalog, ReplicaKey)> {
    let mut nodes = Vec::new();
    let test = exercise_cluster(fixture, &mut nodes);
    let outcome = std::panic::AssertUnwindSafe(test).catch_unwind().await;

    let mut cleanup: Result<()> = Ok(());
    for node in nodes {
        cleanup = cleanup.and(stop_guests(&node).await);
        cleanup = cleanup.and(node.shutdown().await.map_err(Into::into));
    }

    let cgroup = host::cgroup_parent(fixture.node_id);
    if cgroup.try_exists()? {
        cleanup = cleanup.and(std::fs::remove_dir(cgroup).map_err(Into::into));
    }

    match outcome {
        Ok(result) => {
            let saved = result?;
            cleanup?;
            Ok(saved)
        }
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Keep each started node available to cleanup if a later join or turn fails.
async fn exercise_cluster(
    fixture: &Fixture,
    nodes: &mut Vec<Box<HeadlessNode>>,
) -> Result<(ReplicaCatalog, ReplicaKey)> {
    for index in 0..3 {
        let root = fixture._directory.path().join(format!("storage-{index}"));
        nodes.push(storage_node(&root, (index == 0).then_some(fixture)).await?);
    }

    let worker = &nodes[0];
    for peer in &nodes[1..] {
        let token = worker.current_join_token().await?;
        peer.join_anchor_addr(&worker.client_addr(), &token).await?;
    }
    wait_for_storage(nodes).await?;

    let socket = worker
        .start_local_admin_socket_at(fixture._directory.path().join("mantissa.sock"))
        .await?;
    let client = ClientConfig {
        socket: Some(socket),
        ..Default::default()
    };

    exercise_workspace(fixture, worker, &client).await?;
    let catalog = worker.replica_catalog_for_test()?;
    let repo = lose_quorum_before_detach(nodes).await?;

    Ok((catalog, repo))
}

/// A failed assertion can leave a child without a volume running. Storage
/// shutdown only stops workloads that have mounts.
async fn stop_guests(node: &HeadlessNode) -> Result<()> {
    let workloads = &node.controllers.workloads;
    for guest in node.stores.runtime_instances.list()? {
        workloads.request_workload_stop(guest.workload_id).await?;
        workloads
            .reconcile_requested_stop(guest.workload_id)
            .await?;
    }

    Ok(())
}

/// Start a replica for the workspace. Only the worker has the verification
/// key and image registries needed to start a guest.
async fn storage_node(root: &Path, worker: Option<&Fixture>) -> Result<Box<HeadlessNode>> {
    std::fs::create_dir_all(root.join("replicas"))?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?;
    let mut storage = ReplicatedVolumeConfig::with_defaults(
        root.join("replicas"),
        root.join("storage.redb"),
        root.join("mounts"),
        address,
        address,
        "/usr/sbin/wipefs".into(),
        "/usr/sbin/mkfs.ext4".into(),
        "/usr/sbin/resize2fs".into(),
        "/usr/sbin/mkfs.xfs".into(),
        "/usr/sbin/xfs_growfs".into(),
    );
    storage.heartbeat_interval_ms = 100;
    storage.election_timeout_min_ms = 500;
    storage.election_timeout_max_ms = 1_000;

    let id = worker.map_or_else(Uuid::new_v4, |fixture| fixture.node_id);
    let keys = agent_keys(id);

    // An empty runtime set keeps storage peers from discovering Firecracker
    // on the test host and accepting a child that has no volume binding.
    let config = HeadlessConfig {
        runtime_set: worker.is_none().then(RuntimeSet::default),
        images: worker.map(|fixture| fixture.images.clone()),
        transport: HeadlessTransport::Tcp {
            addr: "127.0.0.1:0".into(),
        },
        sync_tick: Some(Duration::from_millis(100)),
        gossip_tick: Some(Duration::from_millis(100)),
        global_metadata_sync_tick: Some(Duration::from_millis(100)),
        local_volume_root: Some(root.join("volumes")),
        replicated_volumes: Some(storage),
        ..Default::default()
    };
    let database = Arc::new(Database::create(root.join("node.redb"))?);
    let store = ContentStore::open(root.join("registry"), Default::default())?;

    HeadlessNode::start_with_stores(database, id, keys, config, Some(listener), Some(store))
        .await
        .map_err(|error| anyhow::anyhow!("start storage node: {error}"))
}

/// First-consumer binding needs all three storage addresses and live peer sessions.
async fn wait_for_storage(nodes: &[Box<HeadlessNode>]) -> Result<()> {
    tokio::time::timeout(TURN_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        'wait: loop {
            poll.tick().await;
            for node in nodes {
                let peers = &node.registries.peers;
                peers.connect_known_peers(true).await?;
                for peer in nodes {
                    if !peers
                        .peer_value_unscoped(peer.id)
                        .is_some_and(|value| value.replicated_volumes.is_running())
                    {
                        continue 'wait;
                    }
                    if node.id != peer.id && peers.cached_session_for(peer.id).await.is_none() {
                        continue 'wait;
                    }
                }
            }

            return Ok(());
        }
    })
    .await
    .context("replica nodes did not become ready")?
}

/// Use the same first-consumer volume declaration across parent and child requests.
fn replicated_volume(name: &str) -> Result<agents::manifest::AgentVolumeSpec> {
    Ok(serde_json::from_value(json!({
        "name": name,
        "driver": { "replicated": {} },
        "capacity_mb": 64
    }))?)
}

/// The workspace is a separate guest drive. Keep the patch outside it
/// so the payload can distinguish the two filesystems on every turn.
fn with_workspace(
    mut manifest: agents::AgentManifest,
    name: &str,
) -> Result<agents::AgentManifest> {
    manifest.volumes.push(replicated_volume(name)?);
    manifest.workspace.mount = Some(VolumeMount {
        source: name.into(),
        target: "/work/repo".into(),
        read_only: false,
    });

    Ok(manifest)
}

/// Change the workspace between turns, then prove that failed and cancelled
/// turns preserve synced volume writes but leave the private save unchanged.
async fn exercise_workspace(
    fixture: &Fixture,
    worker: &HeadlessNode,
    client: &ClientConfig,
) -> Result<()> {
    let image = fixture._registry.image();
    let setup = agent_manifest(&image, "session", "prepare workspace")?;
    let parent = with_workspace(setup, "repo")?;
    let accepted = agents::run_manifest(client, &parent, Default::default()).await?;
    let id = &accepted.session_id;
    let session = Uuid::parse_str(id)?;
    let saved = accepted.run_id.context("missing setup run")?;
    agents::wait(client, id, Some(saved), Some(TURN_TIMEOUT)).await?;

    let published = agents::publish_snapshot(client, session, Some(saved), None).await?;
    let image = &published.reference;
    for (mount, input) in [
        (None, "child private"),
        (Some("other"), "child private"),
        (Some("repo"), "child edit workspace"),
    ] {
        let mut child = agent_manifest(image, "run", input)?;
        if let Some(name) = mount {
            child = with_workspace(child, name)?;
        }

        let child = agents::run_manifest(client, &child, Default::default()).await?;
        agents::wait(client, &child.session_id, child.run_id, Some(TURN_TIMEOUT))
            .await
            .with_context(|| format!("child with mount {mount:?}"))?;
        restore::close_and_delete(client, &child.session_id).await?;
    }

    check_partial_attachment(worker, client, image).await?;

    let failed = agents::submit_input(client, session, "fail workspace", None, None).await?;
    let failure = agents::wait(client, id, Some(failed), Some(TURN_TIMEOUT)).await;
    ensure!(failure.is_err(), "nonzero exit succeeded");
    let detail = agents::inspect(client, id).await?;
    assert_eq!(detail.last_run().and_then(|run| run.exit_code), Some(7));
    assert_eq!(detail.snapshot.saved_run_id, Some(saved));

    let cancelled = agents::submit_input(client, session, "cancel workspace", None, None).await?;
    wait_for_synced_writes(worker, cancelled).await?;
    agents::cancel(client, id).await?;
    let detail = agents::wait(client, id, Some(cancelled), Some(TURN_TIMEOUT)).await?;
    assert_eq!(
        detail.last_run().map(|run| run.status),
        Some(AgentRunStatusView::Cancelled)
    );
    assert_eq!(detail.snapshot.saved_run_id, Some(saved));

    let check = agents::submit_input(client, session, "verify workspace", None, None).await?;
    let detail = agents::wait(client, id, Some(check), Some(TURN_TIMEOUT)).await?;
    assert_eq!(detail.snapshot.saved_run_id, Some(check));
    restore::close_and_delete(client, id).await?;

    let survivor = with_workspace(
        agent_manifest(image, "run", "child verify workspace")?,
        "repo",
    )?;
    let child = agents::run_manifest(client, &survivor, Default::default()).await?;
    agents::wait(client, &child.session_id, child.run_id, Some(TURN_TIMEOUT)).await?;
    restore::close_and_delete(client, &child.session_id).await
}

/// Read the same generation that the scheduler resolved for this workspace.
fn volume_key(worker: &HeadlessNode, name: &str) -> Result<ReplicaKey> {
    let registry = &worker.registries.volumes;
    let volume = registry
        .list_specs()?
        .into_iter()
        .find(|volume| volume.name == name)
        .with_context(|| format!("missing volume {name}"))?;
    let plan = registry
        .get_plan(volume.id)?
        .context("missing volume plan")?;

    Ok(ReplicaKey::from(&plan.descriptor.to_storage()?))
}

/// Stop the other two replicas after acquiring a writer. Losing quorum
/// must permit local cleanup while preventing a new VM from taking over.
async fn lose_quorum_before_detach(nodes: &mut Vec<Box<HeadlessNode>>) -> Result<ReplicaKey> {
    let repo = volume_key(&nodes[0], "repo")?;
    let owner = Uuid::new_v4();
    nodes[0].claim_guest_volume_for_test(repo, owner).await?;
    while nodes.len() > 1 {
        nodes.pop().expect("storage peer").shutdown().await?;
    }

    let worker = &nodes[0];
    worker.release_guest_volume_for_test(repo, owner).await?;
    let next = worker
        .claim_guest_volume_for_test(repo, Uuid::new_v4())
        .await;
    assert!(
        next.is_err(),
        "guest acquired a writer before fencing completed"
    );

    Ok(repo)
}

/// Hold the second drive for another VM. A failed launch must release
/// the first drive and leave the other VM's claim intact.
async fn check_partial_attachment(
    worker: &HeadlessNode,
    client: &ClientConfig,
    image: &str,
) -> Result<()> {
    let repo = volume_key(worker, "repo")?;
    let other = volume_key(worker, "other")?;
    let owner = Uuid::new_v4();
    worker.claim_guest_volume_for_test(repo, owner).await?;

    let mut child = with_workspace(agent_manifest(image, "session", "child private")?, "repo")?;
    child.volumes.push(replicated_volume("other")?);
    child.execution.volumes.push(VolumeMount {
        source: "other".into(),
        target: "/work/other".into(),
        read_only: false,
    });

    let run = agents::run_manifest(client, &child, Default::default()).await?;
    let failure = agents::wait(client, &run.session_id, run.run_id, Some(TURN_TIMEOUT))
        .await
        .expect_err("second mount already in use");
    ensure!(
        format!("{failure:#}").contains("/work/repo"),
        "wrong failure: {failure:#}"
    );
    restore::close_and_delete(client, &run.session_id).await?;

    let next = Uuid::new_v4();
    worker.claim_guest_volume_for_test(other, next).await?;
    worker.release_guest_volume_for_test(other, next).await?;
    ensure!(
        worker
            .claim_guest_volume_for_test(repo, next)
            .await
            .is_err(),
        "cleanup released another guest's writer"
    );
    worker.release_guest_volume_for_test(repo, owner).await
}

/// Cancel only after the guest has synced the writes on both filesystems.
/// Subscribe to this run's logs so output from a previous turn cannot count.
async fn wait_for_synced_writes(worker: &HeadlessNode, run: Uuid) -> Result<()> {
    tokio::time::timeout(TURN_TIMEOUT, async {
        let workloads = &worker.controllers.workloads;
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        loop {
            poll.tick().await;
            if let Some(task) = workloads.try_inspect_workload(run).await?
                && task.state == crate::workload::model::WorkloadPhase::Running
            {
                break;
            }
        }

        let (output, mut frames) = tokio::sync::mpsc::channel(1);
        let options = RuntimeLogsOptions {
            follow: true,
            ..Default::default()
        };
        let logs = workloads.stream_local_workload_logs(run, &options, output);
        let marker = async move {
            while let Some(frame) = frames.recv().await {
                if String::from_utf8_lossy(&frame.message).contains("workspace writes synced") {
                    return Ok(());
                }
            }

            anyhow::bail!("guest exited before syncing its workspace")
        };

        tokio::select! {
            result = marker => result,
            result = logs => {
                result?;
                anyhow::bail!("guest logs ended before the sync confirmation")
            }
        }
    })
    .await
    .context("the guest did not confirm both writes")?
}
