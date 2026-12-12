use super::*;
use crate::agents::types::AgentRunStatus;
use crate::scheduler::SlotReservationRequest;
use crate::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode, HeadlessTransport};
use crate::store::local::images::ImageLeaseStore;
use mantissa_client::{agents, config::ClientConfig};
use mantissa_net::noise::NoiseKeys;
use mantissa_registry::ContentStore;
use tokio::task::LocalSet;

mod publication;
mod restore;
mod split;
mod volumes;

const TURN_TIMEOUT: Duration = Duration::from_secs(45);

/// Run the same payload from a container or a published disk. The guest
/// checks the files and agent identity it receives on each turn.
fn agent_manifest(image: &str, lifetime: &str, input: &str) -> Result<agents::AgentManifest> {
    Ok(serde_json::from_value(json!({
        "name": "coding-agent",
        "execution_platform": "microvm",
        "filesystem_lifetime": lifetime,
        "isolation_profile": "firecracker-nono",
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
        "pending_input": input
    }))?)
}

/// Exercise the public client, durable controllers and real guest together.
/// Restart the daemon against the same worker between the first two prompts.
#[tokio::test]
async fn firecracker_agent_restores_successful_turns_after_restart() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("Firecracker runtime")?;
            let database = Arc::new(Database::create(
                fixture._directory.path().join("agents.redb"),
            )?);
            let manifest = agent_manifest(&fixture._registry.image(), "session", "write patch")?;

            let store = ContentStore::open(
                fixture._directory.path().join("registry"),
                Default::default(),
            )?;
            let session = with_agent_node(
                fixture,
                backend,
                database.clone(),
                &store,
                async |node, client| {
                    let accepted =
                        agents::run_manifest(client, &manifest, Default::default()).await?;
                    let session_id = Uuid::parse_str(&accepted.session_id)?;
                    let first = accepted.run_id.context("missing accepted run")?;
                    check_slot_reuse(node, session_id, first).await?;

                    let detail = agents::wait(
                        client,
                        &accepted.session_id,
                        Some(first),
                        Some(TURN_TIMEOUT),
                    )
                    .await?;
                    assert_eq!(detail.snapshot.bound_node_id, Some(node.id));
                    assert_eq!(detail.snapshot.saved_run_id, Some(first));

                    Ok(session_id)
                },
            )
            .await?;

            let leases = ImageLeaseStore::new(fixture.database.clone())?;
            with_agent_node(fixture, backend, database, &store, async |node, client| {
                let id = session.to_string();
                let second = agents::submit_input(client, session, "add test", None, None).await?;
                let detail = agents::wait(client, &id, Some(second), Some(TURN_TIMEOUT)).await?;
                assert_eq!(detail.snapshot.saved_run_id, Some(second));
                assert_eq!(detail.runs.len(), 1, "wait returned unrelated history");

                let failed = agents::submit_input(client, session, "fail", None, None).await?;
                let failure = agents::wait(client, &id, Some(failed), Some(TURN_TIMEOUT)).await;
                assert!(failure.is_err(), "nonzero exit must fail the turn");
                let detail = agents::inspect(client, &id).await?;
                assert_eq!(detail.snapshot.saved_run_id, Some(second));
                assert_eq!(detail.last_run().and_then(|run| run.exit_code), Some(7));

                let publication =
                    publication::publish(node, client, &store, session, second, failed).await?;

                let last = agents::submit_input(client, session, "check files", None, None).await?;
                let detail = agents::wait(client, &id, Some(last), Some(TURN_TIMEOUT)).await?;
                assert_eq!(detail.snapshot.saved_run_id, Some(last));
                publication.check_replacement(client, session, last).await?;

                let closed = agents::close(client, &id).await?;
                assert_eq!(closed.saved_run_id, None);
                tokio::time::timeout(TURN_TIMEOUT, async {
                    let mut poll = tokio::time::interval(Duration::from_millis(100));
                    while !leases.list()?.is_empty() {
                        poll.tick().await;
                    }

                    Ok::<_, anyhow::Error>(())
                })
                .await
                .context("close did not release all session disks")??;

                publication.restore_on_workers(node).await?;
                publication.retry_after_close(client, session).await?;

                Ok(())
            })
            .await
        })
        .await
}

/// Give each test worker distinct keys that survive its simulated restart.
fn agent_keys(id: Uuid) -> HeadlessKeys {
    let noise = blake3::derive_key("agent test noise identity", id.as_bytes());
    let signing = blake3::derive_key("agent test signing identity", id.as_bytes());
    HeadlessKeys::new(
        Arc::new(NoiseKeys::from_private_bytes(noise)),
        ed25519_dalek::SigningKey::from_bytes(&signing),
    )
}

/// Drop the local task set after shutdown so no old controller keeps an image lease open.
async fn with_agent_node<T>(
    fixture: &Fixture,
    backend: &FirecrackerRuntimeBackend,
    database: Arc<Database>,
    store: &ContentStore,
    test: impl AsyncFnOnce(&mut HeadlessNode, &ClientConfig) -> Result<T>,
) -> Result<T> {
    let root = fixture._directory.path();

    let keys = agent_keys(fixture.node_id);
    let config = HeadlessConfig {
        transport: HeadlessTransport::Tcp {
            addr: "127.0.0.1:0".into(),
        },
        sync_tick: Some(Duration::from_millis(50)),
        images: Some(fixture.images.clone()),
        runtime_set: Some(RuntimeSet::singleton(
            "firecracker",
            Arc::new(backend.clone()),
        )),
        local_volume_root: Some(root.join("volumes")),
        ..Default::default()
    };

    LocalSet::new()
        .run_until(Box::pin(async {
            let mut node = HeadlessNode::start_with_stores(
                database,
                fixture.node_id,
                keys,
                config,
                None,
                Some(store.clone()),
            )
            .await
            .map_err(|error| anyhow::anyhow!("start agent node: {error}"))?;
            let socket = node
                .start_local_admin_socket_at(root.join("mantissa.sock"))
                .await?;
            let client = ClientConfig {
                socket: Some(socket),
                ..Default::default()
            };
            let result = test(&mut node, &client).await;
            node.shutdown().await?;

            result
        }))
        .await
}

/// Reserve a released slot for a different workload while the turn is still Saving.
async fn check_slot_reuse(node: &HeadlessNode, session: Uuid, run: Uuid) -> Result<()> {
    tokio::time::timeout(TURN_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        loop {
            poll.tick().await;
            let runs = node.controllers.agents.list_runs(Some(session))?;
            let current = runs
                .iter()
                .find(|candidate| candidate.id == run)
                .context("missing accepted run")?;
            ensure!(
                !current.is_terminal(),
                "expected Saving, got {:?}: {:?}",
                current.status,
                current.status_detail
            );
            if current.status == AgentRunStatus::Saving {
                break;
            }
        }

        let spec = node.controllers.workloads.inspect_workload(run).await?;
        ensure!(
            spec.slot_ids.is_empty() && spec.slot_id.is_none(),
            "saving still owns slots"
        );
        let scheduler = &node.controllers.scheduler;
        let snapshot = scheduler
            .snapshot()
            .await?
            .context("missing scheduler snapshot")?;
        let slot_id = snapshot.slots.first().context("missing slot")?.slot_id;
        let reservation = SlotReservationRequest {
            slot_id,
            owner: node.id,
            task_id: Some(Uuid::new_v4()),
            group_id: None,
        };
        let reserved = scheduler
            .reserve_slots(snapshot.version, vec![reservation])
            .await?;
        scheduler.free_slots(reserved.version, [slot_id]).await?;

        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("agent did not enter Saving")?
}
