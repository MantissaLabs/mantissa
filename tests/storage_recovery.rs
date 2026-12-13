#[macro_use]
mod common;

use mantissa::cluster::ClusterViewId;
use mantissa::runtime::set::RuntimeSet;
use mantissa::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, new_in_memory_runtime_backend};
use mantissa::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode};
use mantissa::store::replicated::cluster_views::ClusterNameRecord;
use mantissa_net::noise::NoiseKeys;
use mantissa_store::database::Database;
use redb::{BackendError, StorageBackend, backends::InMemoryBackend};
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use uuid::Uuid;

#[derive(Debug)]
struct CommitFailureBackend {
    bytes: Arc<InMemoryBackend>,
    fail_next_sync: Arc<AtomicBool>,
    header_written: Arc<AtomicBool>,
}

impl StorageBackend for CommitFailureBackend {
    /// Keeps the same persisted fixture bytes available after Redb reopens.
    fn len(&self) -> Result<u64, BackendError> {
        self.bytes.len()
    }

    /// Allows recovery to read the complete outcome of the failed commit.
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.bytes.read(offset, out)
    }

    /// Allows node bootstrap to create all normal state tables.
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.bytes.set_len(len)
    }

    /// Fails after commit writes reach storage, leaving file-growth synchronization intact.
    fn sync_data(&self) -> Result<(), BackendError> {
        let header_written = self.header_written.swap(false, Ordering::AcqRel);
        if header_written && self.fail_next_sync.swap(false, Ordering::AcqRel) {
            return Err(io::Error::other("injected node commit failure").into());
        }

        self.bytes.sync_data()
    }

    /// Tracks Redb's header at offset zero so file-growth synchronization cannot consume
    /// the fault intended for commit synchronization.
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.bytes.write(offset, data)?;
        if offset == 0 {
            self.header_written.store(true, Ordering::Release);
        }

        Ok(())
    }
}

struct NodeRecoveryFixture {
    node: Box<HeadlessNode>,
    database: Arc<Database>,
    fail_next_sync: Arc<AtomicBool>,
    open_attempts: Arc<AtomicUsize>,
}

/// Starts a node whose existing database users will share one injected commit failure.
async fn start_node_with_commit_failures() -> NodeRecoveryFixture {
    let bytes = Arc::new(InMemoryBackend::default());
    let fail_next_sync = Arc::new(AtomicBool::new(false));
    let backend_fault = fail_next_sync.clone();
    let header_written = Arc::new(AtomicBool::new(false));
    let open_attempts = Arc::new(AtomicUsize::new(0));
    let backend_open_attempts = open_attempts.clone();
    let database = Arc::new(
        Database::with_backend_factory(
            move || {
                backend_open_attempts.fetch_add(1, Ordering::AcqRel);
                Ok(CommitFailureBackend {
                    bytes: bytes.clone(),
                    fail_next_sync: backend_fault.clone(),
                    header_written: header_written.clone(),
                })
            },
            1 << 20,
        )
        .expect("open recoverable node database"),
    );
    let node = HeadlessNode::new_with(
        database.clone(),
        Uuid::new_v4(),
        HeadlessKeys::new(
            Arc::new(NoiseKeys::from_private_bytes([0x31; 32])),
            ed25519_dalek::SigningKey::from_bytes(&[0x41; 32]),
        ),
        HeadlessConfig {
            runtime_set: Some(RuntimeSet::singleton(
                IN_MEMORY_RUNTIME_BACKEND_KIND,
                new_in_memory_runtime_backend(),
            )),
            ..Default::default()
        },
    )
    .await
    .expect("start node before commit fault");

    NodeRecoveryFixture {
        node,
        database,
        fail_next_sync,
        open_attempts,
    }
}

local_test!(state_commit_failure_recovers_existing_node_and_clients, {
    let NodeRecoveryFixture {
        node,
        database,
        fail_next_sync,
        open_attempts,
    } = start_node_with_commit_failures().await;

    let result = verify_node_state_after_commit_failure(&node, &fail_next_sync).await;
    let shutdown = node.shutdown().await;

    result.expect("recover the existing node after a commit fault");
    shutdown.expect("shut down recovered node");
    assert_eq!(open_attempts.load(Ordering::Acquire), 2);
    assert!(!database.recovery_required());
});

/// Keeps the original RPC client and registries alive across a real commit fault and recovery.
async fn verify_node_state_after_commit_failure(
    node: &HeadlessNode,
    fail_next_sync: &AtomicBool,
) -> anyhow::Result<()> {
    let topology = node.clients.cluster.topology.clone();
    let before = topology.get_cluster_view_request().send().promise.await?;
    let view = ClusterViewId::from_capnp(before.get()?.get_view()?).map_err(anyhow::Error::msg)?;
    let peers = node.registries.peers.peer_values_snapshot()?;
    anyhow::ensure!(peers.iter().any(|(id, _)| *id == node.id));
    let peer_clock = node.stores.peers.change_clock();
    let name = ClusterNameRecord {
        name: "before-recovery".to_string(),
        updated_at_unix_ms: u64::MAX - 2,
        actor_node_id: node.id,
    };
    node.stores
        .cluster_view
        .upsert_cluster_name(view.cluster_id, &name)
        .await?;

    fail_next_sync.store(true, Ordering::Release);
    let mut uncertain = name.clone();
    uncertain.name = "uncertain".to_string();
    uncertain.updated_at_unix_ms = u64::MAX - 1;
    let result = node
        .stores
        .cluster_view
        .upsert_cluster_name(view.cluster_id, &uncertain)
        .await;
    anyhow::ensure!(result.is_err(), "fixture must report its failed commit");
    anyhow::ensure!(node.stores.peers.change_clock() > peer_clock);

    // This registry had a cached snapshot before another domain's commit failed.
    // Access through its existing handle must recover and reload the shared database.
    anyhow::ensure!(
        node.registries.peers.peer_values_snapshot().is_err(),
        "cached peer snapshots must not hide the failed shared database"
    );
    node.stores
        .peers
        .root_digest()
        .await
        .map_err(io::Error::other)?;
    let peers = node.registries.peers.peer_values_snapshot()?;
    anyhow::ensure!(peers.iter().any(|(id, _)| *id == node.id));
    let after = topology.get_cluster_view_request().send().promise.await?;
    let recovered_view =
        ClusterViewId::from_capnp(after.get()?.get_view()?).map_err(anyhow::Error::msg)?;
    anyhow::ensure!(
        recovered_view == view,
        "recovery must preserve node identity and view"
    );

    let mut recovered = name;
    recovered.name = "after-recovery".to_string();
    recovered.updated_at_unix_ms = u64::MAX;
    node.stores
        .cluster_view
        .upsert_cluster_name(view.cluster_id, &recovered)
        .await?;
    let metadata = node
        .stores
        .cluster_view
        .list_cluster_names()?
        .into_iter()
        .find(|(cluster_id, _)| *cluster_id == view.cluster_id)
        .ok_or_else(|| anyhow::anyhow!("recovered cluster metadata is missing"))?;
    anyhow::ensure!(metadata.1 == recovered);

    Ok(())
}

local_test!(join_token_cache_recovers_after_failed_rotation, {
    verify_token_after_failed_rotation(false).await;
});

local_test!(rest_token_cache_recovers_after_failed_rotation, {
    verify_token_after_failed_rotation(true).await;
});

local_test!(
    scheduler_recovers_a_reservation_committed_before_sync_failed,
    {
        let NodeRecoveryFixture {
            node,
            database,
            fail_next_sync,
            open_attempts,
        } = start_node_with_commit_failures().await;
        let result =
            verify_reservations_after_commit_failure(&node, &database, &fail_next_sync).await;
        let shutdown = node.shutdown().await;

        result.expect("recover scheduler reservations after an uncertain commit");
        shutdown.expect("shut down recovered scheduler fixture");
        assert_eq!(open_attempts.load(Ordering::Acquire), 2);
    }
);

/// Reloads a reservation that reached storage before commit reported failure, then releases it.
async fn verify_reservations_after_commit_failure(
    node: &HeadlessNode,
    database: &Database,
    fail_next_sync: &AtomicBool,
) -> anyhow::Result<()> {
    use mantissa::scheduler::{SlotReservationRequest, SlotState};
    use mantissa_store::uuid_key::UuidKey;

    let scheduler = &node.controllers.scheduler;
    let before = scheduler
        .snapshot()
        .await?
        .ok_or_else(|| anyhow::anyhow!("scheduler is not initialized"))?;
    let slot_id = before
        .slots
        .first()
        .ok_or_else(|| anyhow::anyhow!("scheduler has no test slot"))?
        .slot_id;

    // Another coordinator owns this reservation, so local orphan cleanup must retain it
    // while this test compares recovered snapshots with the node's controllers running.
    let reservation_owner = Uuid::new_v4();
    fail_next_sync.store(true, Ordering::Release);
    let reservation = scheduler
        .reserve_slots(
            before.version,
            vec![SlotReservationRequest {
                slot_id,
                owner: reservation_owner,
                task_id: None,
                group_id: None,
            }],
        )
        .await;
    anyhow::ensure!(
        reservation.is_err(),
        "fixture must fail reservation commit synchronization"
    );
    database.recover().await?;

    // This backend retains every write preceding the failed sync. Redb must recover
    // that complete reservation even though the scheduler rolled its optimistic view back.
    let durable = node
        .stores
        .scheduler_store
        .get_snapshot(&UuidKey::from(node.id))
        .map_err(io::Error::other)?
        .and_then(|values| values.as_slice().last().cloned())
        .ok_or_else(|| anyhow::anyhow!("recovered scheduler snapshot is missing"))?;
    anyhow::ensure!(
        durable.version > before.version,
        "fixture must recover the committed reservation"
    );
    let admitted = scheduler
        .reserve_resources(durable.version, Vec::new(), Vec::new())
        .await?;
    anyhow::ensure!(
        admitted == durable,
        "admission must first reload recovered reservations"
    );
    let recovered = scheduler
        .snapshot()
        .await?
        .ok_or_else(|| anyhow::anyhow!("scheduler did not recover"))?;
    anyhow::ensure!(
        recovered == durable,
        "scheduler must reload durable reservations before admitting more tasks"
    );
    anyhow::ensure!(recovered.slots.iter().any(|slot| {
        slot.slot_id == slot_id
            && matches!(&slot.state, SlotState::Reserved(reservation) if reservation.owner == reservation_owner)
    }));

    let released = scheduler.free_slots(recovered.version, [slot_id]).await?;
    anyhow::ensure!(
        released
            .slots
            .iter()
            .any(|slot| slot.slot_id == slot_id && matches!(slot.state, SlotState::Free))
    );
    Ok(())
}

/// Failed rotations must authenticate against the recovered token, whether Redb committed it or not.
async fn verify_token_after_failed_rotation(use_rest_token: bool) {
    use mantissa::store::local::{LocalRestTokenStore, LocalTokenStore};

    let NodeRecoveryFixture {
        node,
        database,
        fail_next_sync,
        open_attempts,
    } = start_node_with_commit_failures().await;
    let result: anyhow::Result<()> = async {
        let previous = if use_rest_token {
            node.stores.rest_token_store.current_token().await?
        } else {
            node.stores.token_store.current_token().await?
        };
        fail_next_sync.store(true, Ordering::Release);
        let rotation = if use_rest_token {
            node.stores.rest_token_store.rotate_and_persist().await
        } else {
            node.stores.token_store.rotate_and_persist().await
        };
        anyhow::ensure!(rotation.is_err(), "fixture must fail token persistence");
        database.recover().await?;

        let persisted = if use_rest_token {
            LocalRestTokenStore::new(database.clone())?.read()?
        } else {
            LocalTokenStore::new(database.clone())?.read()?
        }
        .ok_or_else(|| anyhow::anyhow!("recovered token is missing"))?;
        let cached = if use_rest_token {
            node.stores.rest_token_store.current_token().await?
        } else {
            node.stores.token_store.current_token().await?
        };
        anyhow::ensure!(
            cached == persisted,
            "token cache must match recovered storage"
        );
        let accepted = if use_rest_token {
            node.stores.rest_token_store.matches(&persisted).await
        } else {
            node.stores.token_store.matches(&persisted).await
        };
        anyhow::ensure!(accepted, "persisted token must authenticate after recovery");
        if previous != persisted {
            let accepted = if use_rest_token {
                node.stores.rest_token_store.matches(&previous).await
            } else {
                node.stores.token_store.matches(&previous).await
            };
            anyhow::ensure!(!accepted, "replaced tokens must no longer authenticate");
        }

        Ok(())
    }
    .await;
    let shutdown = node.shutdown().await;

    result.expect("recover token authentication after a failed rotation");
    shutdown.expect("shut down recovered token fixture");
    assert_eq!(open_attempts.load(Ordering::Acquire), 2);
}
