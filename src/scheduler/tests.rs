use super::*;
use mantissa_client::gpu::GpuRequest;

use mantissa_store::codec::StoreValueCodec;

use std::sync::Arc;
use std::time::Duration;

use crate::config::{RuntimeSchedulerConfig, SCHEDULER_MAX_SLOT_COUNT};
use crate::node::info::{Cpu, Memory};
use crate::store::local::LocalSessionStore;
use crate::store::replicated::peers::open_peers_store;
use crate::store::replicated::scheduler::open_scheduler_store;
use ::mantissa_health::HealthMonitor;
use ed25519_dalek::SigningKey;
use mantissa_net::noise::NoiseKeys;
use tempfile::tempdir;

/// Builds one synthetic node with fixed CPU and memory capacity so slot
/// derivation tests can assert allocatable scheduler output precisely.
fn make_test_node(logical_cpus: i32, memory_bytes: u64) -> crate::node::Node {
    let mut node = crate::node::Node::default();
    node.system_info.info.cpu_info = Some(Cpu {
        vendor: None,
        brand: None,
        codename: None,
        frequency: None,
        num_cores: logical_cpus,
        num_logical_cpus: logical_cpus,
        total_logical_cpus: Some(logical_cpus),
        l1_data_cache: None,
        l1_instruction_cache: None,
        l2_cache: None,
        l3_cache: None,
    });
    node.system_info.info.mem_info = Some(Memory {
        total: memory_bytes,
        free: memory_bytes,
        available: memory_bytes,
        used: 0,
        swap_total: 0,
        swap_used: 0,
        swap_free: 0,
    });
    node
}

/// Builds one runtime scheduler config for deterministic slot derivation tests.
fn scheduler_config(
    reserved_cpu_millis: u64,
    reserved_memory_bytes: u64,
    target_slot_cpu_millis: u64,
    target_slot_memory_bytes: u64,
    max_slots: u64,
) -> RuntimeSchedulerConfig {
    RuntimeSchedulerConfig {
        reserved_cpu_millis,
        reserved_memory_bytes,
        target_slot_cpu_millis,
        target_slot_memory_bytes,
        max_slots,
    }
}

/// Keeps each ordinary scheduler fixture's database file alive for the test.
async fn make_scheduler() -> (Scheduler, tempfile::TempDir) {
    let dir = tempdir().expect("tempdir");
    let db_path = dir
        .path()
        .join(format!("scheduler-test-{}.redb", Uuid::new_v4()));
    let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
    let actor = Uuid::new_v4();
    let scheduler = make_scheduler_with_database(db, actor).await;

    (scheduler, dir)
}

/// Wires scheduler dependencies onto one shared database, including fault-injection backends.
async fn make_scheduler_with_database(
    db: Arc<mantissa_store::database::Database>,
    actor: Uuid,
) -> Scheduler {
    let scheduler_store = open_scheduler_store(db.clone(), actor).expect("open store");
    scheduler_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild scheduler store");

    let peers_store = open_peers_store(db.clone(), actor).expect("open peers store");
    peers_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild peers store");

    let noise_keys = NoiseKeys::from_private_bytes([0x11; 32]);
    let session_store =
        LocalSessionStore::open(db.clone(), &noise_keys).expect("open local session store");

    let health_monitor = HealthMonitor::new(actor);

    let registry = Registry::new(
        peers_store,
        session_store,
        SigningKey::from_bytes(&[0xA5; 32]),
        Arc::new(noise_keys),
        actor,
        health_monitor,
        crate::cluster::ClusterViewState::legacy_default(),
    );

    Scheduler::new(scheduler_store, registry, actor).expect("scheduler init")
}

/// Builds a scheduler on a shared database that can fail one commit on demand.
async fn scheduler_with_commit_faults() -> (
    Scheduler,
    Arc<mantissa_store::database::Database>,
    Arc<std::sync::atomic::AtomicBool>,
) {
    use redb::{BackendError, StorageBackend, backends::InMemoryBackend};
    use std::io;
    use std::sync::atomic::AtomicBool;

    #[derive(Debug)]
    struct CommitFailureBackend {
        bytes: Arc<InMemoryBackend>,
        fail_sync: Arc<AtomicBool>,
    }

    impl StorageBackend for CommitFailureBackend {
        /// Reports the shared database size when Redb reopens after a failed commit.
        fn len(&self) -> Result<u64, BackendError> {
            self.bytes.len()
        }

        /// Lets Redb inspect persisted bytes to resolve a failed commit during recovery.
        fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
            self.bytes.read(offset, out)
        }

        /// Lets Redb grow the same backing database during setup and recovery.
        fn set_len(&self, len: u64) -> Result<(), BackendError> {
            self.bytes.set_len(len)
        }

        /// Fails one synchronization after retaining the transaction's writes.
        fn sync_data(&self) -> Result<(), BackendError> {
            if self.fail_sync.swap(false, Ordering::AcqRel) {
                return Err(io::Error::other("injected scheduler commit failure").into());
            }

            self.bytes.sync_data()
        }

        /// Retains writes even when the following synchronization fails.
        fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
            self.bytes.write(offset, data)
        }
    }

    let bytes = Arc::new(InMemoryBackend::default());
    let fail_sync = Arc::new(AtomicBool::new(false));
    let backend_fault = fail_sync.clone();
    let database = Arc::new(
        mantissa_store::database::Database::with_backend_factory(
            move || {
                Ok(CommitFailureBackend {
                    bytes: bytes.clone(),
                    fail_sync: backend_fault.clone(),
                })
            },
            0,
        )
        .unwrap(),
    );
    let scheduler = make_scheduler_with_database(database.clone(), Uuid::new_v4()).await;

    (scheduler, database, fail_sync)
}

/// An update admitted before a fault must not overwrite reservations recovered afterward.
#[tokio::test]
async fn in_flight_update_cannot_overwrite_recovered_reservations() {
    let (scheduler, database, fail_sync) = scheduler_with_commit_faults().await;
    let actor = scheduler.store_key.to_uuid();
    let original = scheduler
        .init_slots([SlotSpec {
            slot_id: 1,
            capacity: SlotCapacity::new(1_000, 1024),
        }])
        .await
        .unwrap();
    let pending_update_guard = scheduler.lock_recovered_state().await.unwrap();
    let mut committed = original.clone();
    committed.version += 1;
    committed.slots[0].state = SlotState::Reserved(SlotReservation {
        owner: actor,
        task_id: None,
        group_id: None,
    });

    fail_sync.store(true, Ordering::Release);
    assert!(
        scheduler
            .store
            .upsert(&scheduler.store_key, committed.clone())
            .await
            .is_err()
    );
    database.recover().await.unwrap();
    assert!(scheduler.persist_snapshot(original).await.is_err());

    let durable = scheduler
        .store
        .get_snapshot(&scheduler.store_key)
        .unwrap()
        .unwrap();
    assert_eq!(durable.as_slice().last(), Some(&committed));
    drop(pending_update_guard);
    assert_eq!(scheduler.snapshot().await.unwrap(), Some(committed));
}

/// Unavailable reservations must fail summary RPCs and remain readable after recovery.
#[tokio::test]
async fn scheduler_summary_preserves_recovery_errors_and_reservations() {
    use mantissa_protocol::scheduling::scheduler as scheduler_rpc;
    use std::rc::Rc;

    let (scheduler, database, fail_sync) = scheduler_with_commit_faults().await;
    let scheduler = Rc::new(scheduler);
    let actor = scheduler.store_key.to_uuid();
    let initial = scheduler
        .init_slots([SlotSpec::new(1, SlotCapacity::new(1_000, 1024))])
        .await
        .unwrap();
    let reserved = scheduler
        .reserve_slots(
            initial.version,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: actor,
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .unwrap();
    let service = crate::scheduler::service::SchedulerService::new(
        scheduler.clone(),
        actor,
        "node-a".to_string(),
        None,
    );
    let client: scheduler_rpc::Client = capnp_rpc::new_client(service);

    // Keep recovery pending after the fault so this read cannot hide the missing error.
    let active_reader = database.begin_read().unwrap();
    fail_sync.store(true, Ordering::Release);
    assert!(
        scheduler
            .store
            .upsert(&scheduler.store_key, reserved.clone())
            .await
            .is_err()
    );

    let mut request = client.summary_request();
    request.get().init_request().set_include_details(true);
    assert!(request.send().promise.await.is_err());
    assert!(scheduler.snapshot().await.is_err());

    drop(active_reader);
    database.recover().await.unwrap();

    let mut request = client.summary_request();
    request.get().init_request().set_include_details(true);
    let response = request.send().promise.await.unwrap();
    let summary = response.get().unwrap().get_summary().unwrap();
    assert_eq!(summary.get_reserved_slots(), 1);
    assert_eq!(summary.get_version(), reserved.version);
}

/// Builds one scheduler snapshot that exercises free, leased, and reserved resources.
fn sample_scheduler_snapshot() -> SchedulerSnapshot {
    let lease = LeaseReservation {
        lease_id: Uuid::new_v4(),
        coordinator_node_id: Uuid::new_v4(),
        task_id: Uuid::new_v4(),
        expires_at_unix_ms: 1_776_000_000_001,
        group_id: Some(Uuid::new_v4()),
    };
    let reservation_owner = Uuid::new_v4();
    let reserved_task = Uuid::new_v4();

    SchedulerSnapshot {
        version: 9,
        slots: vec![
            ResourceSlot {
                slot_id: 1,
                capacity: SlotCapacity::new(500, 256 * 1024 * 1024),
                state: SlotState::Free,
            },
            ResourceSlot {
                slot_id: 2,
                capacity: SlotCapacity::new(1_000, 512 * 1024 * 1024),
                state: SlotState::Leased(lease.clone()),
            },
            ResourceSlot {
                slot_id: 3,
                capacity: SlotCapacity::new(2_000, 1024 * 1024 * 1024),
                state: SlotState::Reserved(SlotReservation {
                    owner: reservation_owner,
                    task_id: Some(reserved_task),
                    group_id: Some(Uuid::new_v4()),
                }),
            },
        ],
        gpu_devices: vec![
            GpuDevice {
                device_id: "gpu-a".to_string(),
                index: 0,
                uuid: Some("GPU-a".to_string()),
                pci_bus_id: Some("0000:01:00.0".to_string()),
                capabilities: crate::gpu::GpuCapabilities {
                    model: "Test GPU A".to_string(),
                    memory_bytes: 16 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
                state: GpuDeviceState::Leased(lease),
            },
            GpuDevice {
                device_id: "gpu-b".to_string(),
                index: 1,
                uuid: None,
                pci_bus_id: None,
                capabilities: crate::gpu::GpuCapabilities {
                    model: "Test GPU B".to_string(),
                    memory_bytes: 24 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
                state: GpuDeviceState::Reserved(GpuDeviceReservation {
                    owner: reservation_owner,
                    task_id: None,
                    group_id: Some(Uuid::new_v4()),
                }),
            },
            GpuDevice {
                device_id: "gpu-c".to_string(),
                index: 2,
                uuid: Some("GPU-c".to_string()),
                pci_bus_id: Some("0000:03:00.0".to_string()),
                capabilities: crate::gpu::GpuCapabilities {
                    model: "Test GPU C".to_string(),
                    memory_bytes: 32 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
                state: GpuDeviceState::Free,
            },
        ],
    }
}

/// Scheduler snapshots should round-trip through the Cap'n Proto store-value codec.
#[test]
fn store_value_codec_roundtrips_scheduler_snapshot() {
    let snapshot = sample_scheduler_snapshot();
    let encoded = snapshot
        .encode_store_value()
        .expect("encode scheduler snapshot");
    let decoded =
        SchedulerSnapshot::decode_store_value(&encoded).expect("decode scheduler snapshot");

    assert_eq!(decoded, snapshot);
}

/// Corrupt snapshots that encode oversized resource lists should fail before allocation.
#[test]
fn store_value_codec_rejects_oversized_scheduler_snapshot() {
    let oversized_snapshot = [
        0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xff, 0x02, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac,
        0xff, 0xff, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x45, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xea, 0xac, 0xac,
        0xac, 0xac, 0xac, 0xa4, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0x5a, 0xac, 0xac,
        0xac, 0xac, 0xac, 0xac, 0xac, 0xea, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xac, 0xea,
        0xac, 0xe5,
    ];

    let error = SchedulerSnapshot::decode_store_value(&oversized_snapshot)
        .expect_err("oversized scheduler snapshot should be rejected");

    assert!(error.to_string().contains("scheduler snapshot slots"));
}

/// Reopening the scheduler store should decode Cap'n Proto MVReg rows from Redb.
#[tokio::test]
async fn scheduler_store_reopens_capnp_rows() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir
        .path()
        .join(format!("scheduler-reopen-{}.redb", Uuid::new_v4()));
    let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create db"));
    let actor = Uuid::new_v4();
    let key = UuidKey::from(actor);
    let snapshot = sample_scheduler_snapshot();

    {
        let store = open_scheduler_store(db.clone(), actor).expect("open scheduler store");
        store
            .upsert(&key, snapshot.clone())
            .await
            .expect("upsert scheduler snapshot");
    }

    let store = open_scheduler_store(db, actor).expect("reopen scheduler store");
    store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild scheduler MST");
    let reopened = store
        .get_snapshot(&key)
        .expect("lookup scheduler snapshot")
        .expect("scheduler snapshot present");

    assert_eq!(reopened.as_slice(), &[snapshot]);
}

/// Installing Firecracker on a busy node must leave existing reservations intact.
/// Once the workload finishes, the same node can afford the image preparation pool.
#[tokio::test]
async fn firecracker_preparation_respects_existing_reservations() -> Result<(), SchedulerError> {
    let (scheduler, _directory) = make_scheduler().await;
    let node = make_test_node(2, 1024 << 20);
    let config = crate::config::Config::default();
    let budget = config.scheduler.for_node(0, Some(&config.runtimes.microvm));

    let original = scheduler
        .initialize_with_node(&node, config.scheduler.for_node(0, None))
        .await?;
    let owner = Uuid::new_v4();
    let requests = original.slots.iter().map(|slot| SlotReservationRequest {
        slot_id: slot.slot_id,
        owner,
        task_id: None,
        group_id: None,
    });
    let busy = scheduler
        .reserve_slots(original.version, requests.collect())
        .await?;

    assert!(!scheduler.can_reserve_preparation(&node, budget));
    assert_eq!(scheduler.snapshot().await?.as_ref(), Some(&busy));

    let slots = busy.slots.iter().map(|slot| slot.slot_id);
    scheduler.free_slots(busy.version, slots).await?;

    assert!(scheduler.can_reserve_preparation(&node, budget));

    Ok(())
}

#[test]
fn derive_slot_specs_applies_scheduler_reserve() {
    let node = make_test_node(4, 512 * 1024 * 1024);
    let specs = Scheduler::derive_slot_specs(
        &node,
        scheduler_config(500, 128 * 1024 * 1024, 100, 128 * 1024 * 1024, 128),
    );

    assert_eq!(specs.len(), 35);
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.cpu_millis)
            .sum::<u64>(),
        3_500
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .sum::<u64>(),
        384 * 1024 * 1024
    );
    assert!(specs.iter().all(|slot| slot.capacity.cpu_millis > 0));
    assert!(specs.iter().all(|slot| slot.capacity.memory_bytes > 0));
}

#[test]
fn derive_slot_specs_uses_memory_granularity_when_memory_dominates() {
    let node = make_test_node(64, 1024 * 1024 * 1024);
    let specs = Scheduler::derive_slot_specs(
        &node,
        scheduler_config(0, 0, 20_000, 128 * 1024 * 1024, 128),
    );

    assert_eq!(specs.len(), 8);
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.cpu_millis)
            .sum::<u64>(),
        64_000
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .sum::<u64>(),
        1024 * 1024 * 1024
    );
    assert!(
        specs
            .iter()
            .all(|slot| slot.capacity.memory_bytes == 128 * 1024 * 1024)
    );
}

#[test]
fn derive_slot_specs_uses_cpu_granularity_when_cpu_dominates() {
    let node = make_test_node(4, 512 * 1024 * 1024);
    let specs =
        Scheduler::derive_slot_specs(&node, scheduler_config(0, 0, 100, 1024 * 1024 * 1024, 128));

    assert_eq!(specs.len(), 40);
    assert!(specs.iter().all(|slot| slot.capacity.cpu_millis == 100));
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .sum::<u64>(),
        512 * 1024 * 1024
    );
    assert!(specs.iter().all(|slot| slot.capacity.memory_bytes > 0));
}

#[test]
fn derive_slot_specs_honors_configured_max_slots_and_balances_capacity() {
    let node = make_test_node(64, 2 * 1024 * 1024 * 1024);
    let specs =
        Scheduler::derive_slot_specs(&node, scheduler_config(0, 0, 100, 64 * 1024 * 1024, 128));

    assert_eq!(specs.len(), 128);
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.cpu_millis)
            .sum::<u64>(),
        64_000
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .sum::<u64>(),
        2 * 1024 * 1024 * 1024
    );
    assert!(
        specs
            .iter()
            .all(|slot| slot.capacity.memory_bytes == 16 * 1024 * 1024)
    );
}

#[test]
fn derive_slot_specs_caps_large_nodes_at_safety_limit_without_dumping_remainder() {
    let node = make_test_node(768, 16 * 1024 * 1024 * 1024 * 1024);
    let specs = Scheduler::derive_slot_specs(
        &node,
        scheduler_config(0, 0, 100, 128 * 1024 * 1024, SCHEDULER_MAX_SLOT_COUNT),
    );

    assert_eq!(specs.len() as u64, SCHEDULER_MAX_SLOT_COUNT);
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.cpu_millis)
            .sum::<u64>(),
        768_000
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .sum::<u64>(),
        16 * 1024 * 1024 * 1024 * 1024
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .min()
            .unwrap(),
        256 * 1024 * 1024
    );
    assert_eq!(
        specs
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .max()
            .unwrap(),
        256 * 1024 * 1024
    );
}

#[test]
fn derive_slot_specs_returns_empty_when_reserve_consumes_capacity() {
    let node = make_test_node(1, 128 * 1024 * 1024);
    let specs = Scheduler::derive_slot_specs(
        &node,
        scheduler_config(2_000, 256 * 1024 * 1024, 100, 128 * 1024 * 1024, 128),
    );

    assert!(specs.is_empty());
}

#[tokio::test]
async fn init_slots_sets_free_state() {
    let (scheduler, _dir) = make_scheduler().await;
    let snapshot = scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(3, SlotCapacity::new(1000, 1024 * 1024 * 1024)),
        ])
        .await
        .unwrap();
    assert_eq!(snapshot.version, 0);
    assert_eq!(snapshot.slots.len(), 3);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
    assert_eq!(snapshot.slots[0].capacity.cpu_millis, 500);
    assert_eq!(snapshot.slots[0].capacity.memory_bytes, 512 * 1024 * 1024);

    let Some(current) = scheduler.snapshot().await.unwrap() else {
        panic!("missing snapshot");
    };
    assert_eq!(current.version, 0);
}

#[tokio::test]
async fn reserve_slots_marks_slots() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(10, SlotCapacity::new(1000, 1024 * 1024 * 1024)),
            SlotSpec::new(20, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let owner = Uuid::new_v4();
    let task = Uuid::new_v4();
    let group = Uuid::new_v4();
    let snapshot = scheduler
        .reserve_slots(
            0,
            vec![SlotReservationRequest {
                slot_id: 10,
                owner,
                task_id: Some(task),
                group_id: Some(group),
            }],
        )
        .await
        .unwrap();

    assert_eq!(snapshot.version, 1);
    let slot10 = snapshot
        .slots
        .iter()
        .find(|slot| slot.slot_id == 10)
        .expect("slot 10");
    match &slot10.state {
        SlotState::Reserved(res) => {
            assert_eq!(res.owner, owner);
            assert_eq!(res.task_id, Some(task));
            assert_eq!(res.group_id, Some(group));
        }
        _ => panic!("slot 10 not reserved"),
    }
}

#[tokio::test]
async fn reserve_slots_conflict_returns_error() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(
            1,
            SlotCapacity::new(1000, 1024 * 1024 * 1024),
        )])
        .await
        .unwrap();

    let owner = Uuid::new_v4();
    scheduler
        .reserve_slots(
            0,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner,
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .unwrap();

    let err = scheduler
        .reserve_slots(
            1,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: Uuid::new_v4(),
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .expect_err("conflict expected");

    match err {
        SchedulerError::SlotsUnavailable {
            conflicts,
            snapshot,
        } => {
            assert_eq!(conflicts, vec![1]);
            assert_eq!(snapshot.version, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let current = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(current.version, 1);
    assert!(matches!(current.slots[0].state, SlotState::Reserved(_)));
}

#[tokio::test]
async fn free_slots_releases_reservations() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(
            5,
            SlotCapacity::new(1000, 1024 * 1024 * 1024),
        )])
        .await
        .unwrap();

    let owner = Uuid::new_v4();
    scheduler
        .reserve_slots(
            0,
            vec![SlotReservationRequest {
                slot_id: 5,
                owner,
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .unwrap();

    let snapshot = scheduler.free_slots(1, [5]).await.unwrap();
    assert_eq!(snapshot.version, 2);
    assert!(matches!(snapshot.slots[0].state, SlotState::Free));
}

#[tokio::test]
async fn free_slots_unknown_slot_errors() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(
            5,
            SlotCapacity::new(1000, 1024 * 1024 * 1024),
        )])
        .await
        .unwrap();

    let err = scheduler.free_slots(0, [9]).await.expect_err("unknown");
    match err {
        SchedulerError::UnknownSlots { unknown, .. } => {
            assert_eq!(unknown, vec![9]);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn reserve_slots_version_mismatch() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let err = scheduler
        .reserve_slots(
            5,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: Uuid::new_v4(),
                task_id: None,
                group_id: None,
            }],
        )
        .await
        .expect_err("version mismatch");

    match err {
        SchedulerError::SnapshotMismatch {
            expected_version,
            current_version,
            ..
        } => {
            assert_eq!(expected_version, 5);
            assert_eq!(current_version, 0);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

/// A late cancellation cannot lend a running VM's devices to a second workload.
#[tokio::test]
async fn vm_gpu_stays_reserved_until_runtime_cleanup() -> anyhow::Result<()> {
    use crate::runtime::set::RuntimeSet;
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use std::collections::BTreeMap;

    let (scheduler, _directory) = make_scheduler().await;
    let backend = Arc::new(InMemoryRuntimeBackend::default());
    scheduler.set_runtime_set(RuntimeSet::singleton("in-memory", backend.clone()));

    let device = "vfio:0000:01:00.0";
    let slot = SlotSpec::new(1, SlotCapacity::new(500, 512 << 20));
    let gpu = GpuDeviceSpec::new(device, 0, None, Some("0000:01:00.0".into()), "VM GPU", 0);
    let initial = scheduler.init_resources([slot], [gpu]).await?;

    let task_id = Uuid::new_v4();
    let coordinator = Uuid::new_v4();
    let group = Uuid::new_v4();
    let intent = ExactTaskLeaseIntent {
        task_id,
        slot_ids: vec![1],
        gpu_device_ids: vec![device.into()],
    };
    let prepared = scheduler
        .prepare_exact_task_lease_group(initial.version, coordinator, group, 30_000, vec![intent])
        .await?;
    let reserved = scheduler
        .commit_task_lease_group(group, coordinator, &prepared.leases)
        .await?;
    backend.set_owned_slots(BTreeMap::from([(1, task_id)]));
    backend.set_owned_gpus(BTreeMap::from([(device.into(), task_id)]));

    let release = scheduler
        .free_resources(reserved.version, vec![], vec![device.into()])
        .await;
    assert!(
        matches!(release, Err(SchedulerError::RuntimeOwnership(_))),
        "the GPU was released while still attached"
    );

    let cancelled = scheduler.abort_task_lease_group(coordinator, group).await?;
    assert_eq!(cancelled, reserved, "cancellation released VM resources");

    backend.set_owned_slots(BTreeMap::new());
    backend.set_owned_gpus(BTreeMap::new());
    let released = scheduler.abort_task_lease_group(coordinator, group).await?;
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);
    assert_eq!(released.slots[0].state, SlotState::Free);

    Ok(())
}

/// Durable runtime ownership survives task deletion and blocks capacity release until cleanup.
#[tokio::test]
async fn runtime_ownership_keeps_scheduler_slots_reserved_until_cleanup() {
    use crate::runtime::set::RuntimeSet;
    use crate::runtime::testing::InMemoryRuntimeBackend;

    let (scheduler, _directory) = make_scheduler().await;
    let backend = Arc::new(InMemoryRuntimeBackend::default());
    let runtimes = RuntimeSet::singleton("in-memory", backend.clone());
    scheduler.set_runtime_set(runtimes.clone());
    scheduler
        .init_slots([SlotSpec::new(1, SlotCapacity::new(1000, 64 << 20))])
        .await
        .expect("initialize scheduler");
    let task = Uuid::new_v4();
    let reserved = scheduler
        .reserve_slots(
            0,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner: Uuid::new_v4(),
                task_id: Some(task),
                group_id: None,
            }],
        )
        .await
        .expect("reserve task capacity");
    let guard = runtimes.slot_release_guard().await;
    let release = scheduler.free_slots(reserved.version, [1]);
    tokio::pin!(release);

    assert!(
        futures::poll!(release.as_mut()).is_pending(),
        "release ignored the pre-boot reservation barrier"
    );
    backend.set_owned_slots(std::collections::BTreeMap::from([(1, task)]));
    drop(guard);

    assert!(matches!(
        release.await,
        Err(SchedulerError::RuntimeOwnership(_))
    ));
    let retained = scheduler
        .snapshot()
        .await
        .expect("read retained capacity")
        .expect("scheduler snapshot");
    assert_eq!(
        retained, reserved,
        "failed release changed scheduler capacity"
    );

    backend.set_owned_slots(Default::default());
    let released = scheduler
        .free_slots(reserved.version, [1])
        .await
        .expect("release after runtime cleanup");

    assert!(matches!(released.slots[0].state, SlotState::Free));
}

/// Stale peer support cannot reserve any slots after the local backend is withdrawn.
#[tokio::test]
async fn prepare_task_leases_rechecks_runtime_health_before_mutation() {
    use crate::runtime::set::RuntimeSet;
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use crate::runtime::types::RuntimeSupportContract;
    use crate::workload::execution::ExecutionAssignment;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};

    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))])
        .await
        .expect("init slots");
    let runtimes = RuntimeSet::singleton("in-memory", Arc::new(InMemoryRuntimeBackend::default()));
    scheduler.set_runtime_set(runtimes.clone());
    let mut contract =
        RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None);
    contract.backend_kind = "in-memory".into();
    let resources = contract
        .overhead
        .reserve(250, 128 * 1024 * 1024, false)
        .expect("test reservation");
    let intent = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        cpu_millis: 250,
        memory_bytes: 128 * 1024 * 1024,
        gpu: Default::default(),
        execution_assignment: Some(ExecutionAssignment {
            platform: None,
            contract,
            resources,
        }),
    };
    let before = scheduler
        .snapshot()
        .await
        .expect("scheduler snapshot")
        .expect("initialized scheduler");
    runtimes
        .set_unavailable("in-memory", Some("backend stopped".into()))
        .expect("withdraw backend");

    let result = scheduler
        .prepare_task_leases(Uuid::new_v4(), 30_000, vec![intent])
        .await;

    assert!(matches!(
        result,
        Err(SchedulerError::RuntimeUnavailable { .. })
    ));
    assert_eq!(
        scheduler
            .snapshot()
            .await
            .expect("snapshot after rejection")
            .expect("initialized scheduler"),
        before
    );
}

#[tokio::test]
async fn prepare_task_leases_prepares_exact_bindings() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(3, SlotCapacity::new(1_000, 1024 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let task_a = Uuid::new_v4();
    let task_b = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            30_000,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: task_a,
                    cpu_millis: 1_500,
                    memory_bytes: 1536 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: task_b,
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
            ],
        )
        .await
        .unwrap();

    assert_eq!(prepared.leases.len(), 2);
    assert_eq!(prepared.leases[0].task_id, task_a);
    assert_eq!(prepared.leases[0].slot_ids, vec![1, 3]);
    assert_eq!(prepared.leases[1].task_id, task_b);
    assert_eq!(prepared.leases[1].slot_ids, vec![2]);

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 1);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Leased(_)))
    );
}

#[tokio::test]
async fn prepare_task_leases_is_atomic_on_failure() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let err = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            30_000,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 1_500,
                    memory_bytes: 1536 * 1024 * 1024,
                    gpu: Default::default(),
                },
            ],
        )
        .await
        .expect_err("batch should fail atomically");

    match err {
        SchedulerError::InsufficientResources { snapshot, .. } => {
            assert_eq!(snapshot.version, 0);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 0);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
}

/// Model the two driver names and PCI address formats for one physical card.
fn gpu_driver_bindings() -> (GpuDeviceSpec, GpuDeviceSpec) {
    let docker = GpuDeviceSpec::new(
        "GPU-docker",
        0,
        Some("GPU-docker".into()),
        Some("00000000:AB:00.0".into()),
        "Docker GPU",
        0,
    );
    let vfio = GpuDeviceSpec::new(
        "vfio:0000:ab:00.0",
        0,
        None,
        Some("0000:ab:00.0".into()),
        "VM GPU",
        0,
    );

    (docker, vfio)
}

/// A stale NVML record cannot double the capacity of a verified VFIO function.
#[tokio::test]
async fn gpu_inventory_cannot_offer_one_card_to_both_runtimes() -> anyhow::Result<()> {
    let (scheduler, _directory) = make_scheduler().await;
    let (docker, vfio) = gpu_driver_bindings();
    let mut unknown = docker.clone();
    unknown.device_id = "GPU-missing-pci".into();
    unknown.pci_bus_id = None;

    let initial = scheduler
        .init_resources([], [docker, unknown, vfio.clone()])
        .await?;

    assert_eq!(initial.gpu_devices.len(), 1);
    assert_eq!(initial.gpu_devices[0].device_id, vfio.device_id);

    Ok(())
}

/// A surviving VM must block its PCI address even when the scheduler
/// starts without a saved GPU row or the worker changed driver bindings.
#[tokio::test]
async fn vm_gpu_ownership_repairs_missing_scheduler_reservations() -> anyhow::Result<()> {
    use crate::runtime::set::RuntimeSet;
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use std::collections::BTreeMap;

    let (scheduler, _directory) = make_scheduler().await;
    let backend = Arc::new(InMemoryRuntimeBackend::default());
    let (docker, vfio) = gpu_driver_bindings();
    let task = Uuid::new_v4();
    backend.set_owned_gpus(BTreeMap::from([(vfio.device_id.clone(), task)]));
    scheduler.set_runtime_set(RuntimeSet::singleton("in-memory", backend.clone()));

    let initial = scheduler.init_resources([], [docker.clone()]).await?;
    assert_eq!(initial.gpu_devices.len(), 1);
    assert_eq!(initial.gpu_devices[0].device_id, vfio.device_id);
    assert!(matches!(
        &initial.gpu_devices[0].state,
        GpuDeviceState::Reserved(owner) if owner.task_id == Some(task)
    ));

    backend.set_owned_gpus(BTreeMap::new());
    let released = scheduler
        .free_resources(initial.version, vec![], vec![vfio.device_id])
        .await?;
    assert_eq!(released.gpu_devices.len(), 1);
    assert_eq!(released.gpu_devices[0].device_id, docker.device_id);
    assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);

    Ok(())
}

/// A GPU cannot be reserved twice under different scheduler aliases, even
/// when the worker cannot read its PCI address.
#[test]
fn docker_gpu_aliases_share_one_physical_card() {
    let (mut docker, _) = gpu_driver_bindings();
    docker.pci_bus_id = None;
    let mut alias = docker.clone();
    alias.device_id = "0".into();

    let inventory = super::gpus::inventory([docker.clone(), alias]);

    assert_eq!(inventory.len(), 1);
    assert_eq!(inventory[0].device_id, "0");
    assert_eq!(inventory[0].uuid, docker.uuid);
}

/// Changing the driver or alias cannot expose a second name for a GPU before cleanup.
/// The release publishes the new binding and removes the old one atomically.
#[tokio::test]
async fn recovered_gpu_reservation_blocks_rebinding_until_release() -> anyhow::Result<()> {
    let (docker, vfio) = gpu_driver_bindings();
    let mut moved = docker.clone();
    moved.device_id = "0".into();
    moved.pci_bus_id = Some("0000:03:00.0".into());

    for (case, previous, next) in [
        ("GPU moved and renamed", docker.clone(), moved),
        ("Docker to Firecracker", docker.clone(), vfio.clone()),
        ("Firecracker to Docker", vfio, docker),
    ] {
        let (scheduler, _directory) = make_scheduler().await;
        let capacity = SlotCapacity::new(500, 512 << 20);
        let initial = scheduler
            .init_resources([SlotSpec::new(1, capacity)], [previous.clone()])
            .await?;
        let request = GpuReservationRequest {
            device_id: previous.device_id.clone(),
            owner: Uuid::new_v4(),
            task_id: Some(Uuid::new_v4()),
            group_id: None,
        };
        let busy = scheduler
            .reserve_resources(initial.version, vec![], vec![request])
            .await?;

        let recovered = scheduler
            .reconcile_recovered_resources(busy.version, vec![next.clone()], capacity)
            .await?;

        // The reservation survives, but the old driver can no longer verify the model.
        let mut expected = busy;
        expected.version += 1;
        expected.gpu_devices[0].capabilities = Default::default();
        assert_eq!(recovered, expected, "{case} changed the saved binding");

        let released = scheduler
            .free_resources(recovered.version, vec![], vec![previous.device_id])
            .await?;
        assert_eq!(released.gpu_devices.len(), 1, "{case} duplicated the card");
        assert_eq!(
            released.gpu_devices[0].device_id, next.device_id,
            "{case} retained an obsolete driver"
        );
        assert_eq!(released.gpu_devices[0].state, GpuDeviceState::Free);
    }

    Ok(())
}

/// A prepared lease keeps its original binding until the owning coordinator
/// replaces it. The next prepare must use the current driver and GPU index.
#[tokio::test]
async fn replacing_a_recovered_gpu_lease_switches_the_binding_atomically() -> anyhow::Result<()> {
    let (scheduler, _directory) = make_scheduler().await;
    let (docker, vfio) = gpu_driver_bindings();
    let capacity = SlotCapacity::new(500, 512 << 20);
    let initial = scheduler
        .init_resources([SlotSpec::new(1, capacity)], [docker.clone()])
        .await?;
    let coordinator = Uuid::new_v4();
    let group = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepare = |version, id| {
        scheduler.prepare_exact_task_lease_group(
            version,
            coordinator,
            group,
            30_000,
            vec![ExactTaskLeaseIntent {
                task_id,
                slot_ids: vec![1],
                gpu_device_ids: vec![id],
            }],
        )
    };

    prepare(initial.version, docker.device_id).await?;
    let leased = scheduler.snapshot().await?.expect("prepared lease");

    let recovered = scheduler
        .reconcile_recovered_resources(leased.version, vec![vfio.clone()], capacity)
        .await?;

    // The previous driver is gone. Keep its lease without advertising stale properties.
    let mut expected = leased;
    expected.version += 1;
    expected.gpu_devices[0].capabilities = Default::default();
    assert_eq!(
        recovered, expected,
        "recovery changed the prepared GPU binding"
    );

    let replacement = prepare(recovered.version, vfio.device_id.clone()).await?;
    assert_eq!(replacement.leases[0].gpu_device_ids, [vfio.device_id]);

    let snapshot = scheduler.snapshot().await?.expect("replacement lease");
    assert_eq!(snapshot.gpu_devices.len(), 1);
    assert_eq!(
        snapshot.gpu_devices[0].device_id,
        replacement.leases[0].gpu_device_ids[0]
    );
    assert!(matches!(
        snapshot.gpu_devices[0].state,
        GpuDeviceState::Leased(_)
    ));

    Ok(())
}

/// A single slot can back only one of two simultaneous requests, even when
/// each request selects a different GPU pool.
#[tokio::test]
async fn concurrent_gpu_requests_cannot_split_a_slot_reservation() -> anyhow::Result<()> {
    let (scheduler, _directory) = make_scheduler().await;
    let (mut docker, vfio) = gpu_driver_bindings();
    docker.pci_bus_id = Some("0000:01:00.0".into());
    let slot = SlotSpec::new(1, SlotCapacity::new(500, 512 << 20));
    let initial = scheduler
        .init_resources([slot], [docker.clone(), vfio.clone()])
        .await?;

    let reserve = |device_id| {
        let owner = Uuid::new_v4();
        let task_id = Some(Uuid::new_v4());
        scheduler.reserve_resources(
            initial.version,
            vec![SlotReservationRequest {
                slot_id: 1,
                owner,
                task_id,
                group_id: None,
            }],
            vec![GpuReservationRequest {
                device_id,
                owner,
                task_id,
                group_id: None,
            }],
        )
    };
    let (container, vm) = tokio::join!(reserve(docker.device_id), reserve(vfio.device_id));

    assert_ne!(
        container.is_ok(),
        vm.is_ok(),
        "exactly one reservation must win"
    );
    let snapshot = scheduler.snapshot().await?.expect("initialized scheduler");
    let SlotState::Reserved(slot) = &snapshot.slots[0].state else {
        panic!("winning request lost its slot");
    };
    let reserved: Vec<_> = snapshot
        .gpu_devices
        .iter()
        .filter_map(|device| match &device.state {
            GpuDeviceState::Reserved(reservation) => Some(reservation.task_id),
            _ => None,
        })
        .collect();
    assert_eq!(
        reserved,
        [slot.task_id],
        "slot and GPU must belong to the same task"
    );

    Ok(())
}

/// A worker without NVML should lease a discovered GPU by count. Withdrawing
/// the backend must also withdraw that capacity on the next initialization.
#[tokio::test]
async fn firecracker_gpu_worker_schedules_by_count_without_nvml() -> anyhow::Result<()> {
    use crate::runtime::set::RuntimeSet;
    use crate::runtime::testing::InMemoryRuntimeBackend;
    use crate::workload::execution::ExecutionAssignment;

    let (scheduler, _directory) = make_scheduler().await;
    let node = make_test_node(2, 2048 << 20);
    let config = scheduler_config(0, 0, 500, 512 << 20, 4);
    let mut backend = InMemoryRuntimeBackend::default();
    backend.vfio_gpu_addresses.push("0000:03:00.0".into());
    let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend));
    scheduler.set_runtime_set(runtimes.clone());

    let initial = scheduler.initialize_with_node(&node, config).await?;
    assert_eq!(initial.gpu_devices.len(), 1);

    let contract = runtimes
        .advertised_support()
        .contracts
        .into_iter()
        .next()
        .expect("worker advertises a Firecracker contract");
    let coordinator = Uuid::new_v4();
    let group = Uuid::new_v4();
    let intent = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        cpu_millis: 250,
        memory_bytes: 128 << 20,
        gpu: GpuRequest::count(1),
        execution_assignment: Some(ExecutionAssignment {
            resources: contract
                .overhead
                .reserve_workload(250, 128 << 20, true, true)?,
            contract,
            platform: None,
        }),
    };

    let mut constrained = intent.clone();
    constrained.gpu.model = "H100".into();
    let unknown = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![constrained.clone()])
        .await;
    assert!(
        matches!(unknown, Err(SchedulerError::InsufficientResources { .. })),
        "a PCI address alone cannot establish the model"
    );

    let prepared = scheduler
        .prepare_task_lease_group(coordinator, group, 30_000, vec![intent.clone()])
        .await?;
    assert_eq!(prepared.leases[0].gpu_device_ids, ["vfio:0000:03:00.0"]);

    scheduler.abort_task_lease_group(coordinator, group).await?;

    // Only the discovered address may contribute capacity, even if the
    // operator supplied measurements for a second card.
    let mut backend = InMemoryRuntimeBackend::default();
    backend.vfio_gpu_addresses.push("0000:03:00.0".into());
    for address in ["0000:03:00.0", "0000:04:00.0"] {
        backend.vfio_capabilities.insert(
            address.into(),
            crate::gpu::GpuCapabilities {
                model: "NVIDIA H100".into(),
                memory_bytes: 79 << 30,
                compute_capability: "9.0".parse().unwrap(),
            },
        );
    }

    let runtimes = RuntimeSet::singleton("firecracker", Arc::new(backend));
    scheduler.set_runtime_set(runtimes.clone());
    let measured = scheduler.initialize_with_node(&node, config).await?;
    assert_eq!(measured.gpu_devices.len(), 1);
    constrained.gpu.min_memory_bytes = 70 << 30;
    constrained.gpu.min_compute_capability = "9.0".parse().unwrap();

    let matched = scheduler
        .prepare_task_lease_group(coordinator, group, 30_000, vec![constrained])
        .await?;
    assert_eq!(matched.leases[0].gpu_device_ids, ["vfio:0000:03:00.0"]);
    scheduler.abort_task_lease_group(coordinator, group).await?;

    let disabled = runtimes.with_disabled("firecracker", "disabled for maintenance".into())?;
    scheduler.set_runtime_set(disabled);
    let unavailable = scheduler.initialize_with_node(&node, config).await?;
    assert!(unavailable.gpu_devices.is_empty());

    let stale = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![intent])
        .await;
    assert!(matches!(
        stale,
        Err(SchedulerError::RuntimeUnavailable { .. })
    ));
    assert_eq!(scheduler.snapshot().await?, Some(unavailable));

    Ok(())
}

/// A peer must lease an isolated VFIO GPU for Firecracker even when a Docker
/// device sorts first. The same inventory cannot serve a second VM.
#[tokio::test]
async fn firecracker_gpu_lease_keeps_docker_capacity_separate() -> anyhow::Result<()> {
    use crate::runtime::types::RuntimeSupportContract;
    use crate::workload::execution::ExecutionAssignment;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};

    let (scheduler, _dir) = make_scheduler().await;
    let docker = "GPU-docker";
    let vfio = "vfio:0000:02:00.0";
    let slots = [1, 2].map(|id| SlotSpec::new(id, SlotCapacity::new(500, 2048 << 20)));
    let devices = [
        GpuDeviceSpec::new(
            docker,
            0,
            Some(docker.into()),
            Some("0000:01:00.0".into()),
            "Container GPU",
            0,
        ),
        GpuDeviceSpec::new(vfio, 0, None, Some("0000:02:00.0".into()), "Guest GPU", 0),
    ];
    let initial = scheduler.init_resources(slots, devices).await?;
    let coordinator = Uuid::new_v4();
    let mut contract =
        RuntimeSupportContract::new(ExecutionPlatform::MicroVm, IsolationMode::Standard, None)
            .with_features(["gpu"]);
    contract.overhead = crate::config::MicrovmRuntimeConfig::default().overhead;
    let vm = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        cpu_millis: 250,
        memory_bytes: 128 << 20,
        gpu: GpuRequest::count(1),
        execution_assignment: Some(ExecutionAssignment {
            resources: contract
                .overhead
                .reserve_workload(250, 128 << 20, true, true)?,
            contract,
            platform: None,
        }),
    };

    let digest = SchedulerDigestValue::from_snapshot(coordinator, &initial);
    let bytes = digest.encode_store_value()?;
    let recovered = SchedulerDigestValue::decode_store_value(&bytes)?;
    assert_eq!(recovered.free_gpu_count(), 2);
    assert_eq!(
        recovered
            .gpu_capacity
            .iter()
            .filter(|group| group.platform == ExecutionPlatform::MicroVm)
            .count(),
        1
    );

    let batch = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![vm.clone()])
        .await?;
    assert_eq!(batch.leases[0].gpu_device_ids, [vfio]);

    let second = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        ..vm.clone()
    };
    let rejected = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![second])
        .await;
    assert!(
        matches!(rejected, Err(SchedulerError::InsufficientResources { .. })),
        "a Docker GPU cannot supply another VM"
    );

    let container = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        execution_assignment: None,
        ..vm
    };
    let batch = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![container])
        .await?;
    assert_eq!(batch.leases[0].gpu_device_ids, [docker]);

    Ok(())
}

/// A request must match every constraint on every card. A failed batch must
/// leave both its earlier GPU choices and CPU slots available for retry.
#[tokio::test]
async fn gpu_leases_match_model_memory_and_compute_on_each_device() -> anyhow::Result<()> {
    use crate::workload::model::ExecutionPlatform;

    let (scheduler, _dir) = make_scheduler().await;
    let slots = (1..=4).map(|id| SlotSpec::new(id, SlotCapacity::new(500, 512 << 20)));
    let devices = [
        ("gpu-a", "NVIDIA H100 80GB HBM3", 80, "9.0"),
        ("gpu-b", "NVIDIA RTX 4090", 24, "8.9"),
        ("gpu-c", "NVIDIA A100-SXM4-80GB", 80, "8.0"),
        ("gpu-d", "NVIDIA H100 80GB HBM3", 80, "9.0"),
    ]
    .into_iter()
    .enumerate()
    .map(|(index, (id, model, gib, version))| {
        let mut spec = GpuDeviceSpec::new(id, index as u32, None, None, model, gib << 30);
        spec.capabilities.compute_capability = version.parse().unwrap();
        spec
    });
    let initial = scheduler.init_resources(slots, devices).await?;
    let coordinator = Uuid::new_v4();
    let inference = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        execution_assignment: None,
        cpu_millis: 250,
        memory_bytes: 128 << 20,
        gpu: GpuRequest {
            min_memory_bytes: 16 << 30,
            ..GpuRequest::count(1)
        },
    };
    let training = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        gpu: GpuRequest {
            model: "h100".into(),
            min_memory_bytes: 70 << 30,
            min_compute_capability: "9.0".parse().unwrap(),
            count: 2,
        },
        ..inference.clone()
    };

    let mut digest = SchedulerDigestValue::from_snapshot(coordinator, &initial);
    digest.gpu_runtime_ready = true;
    let digest = SchedulerDigestValue::decode_store_value(&digest.encode_store_value()?)?;
    assert_eq!(
        digest.gpu_capacity.len(),
        3,
        "identical devices share one group"
    );
    assert!(digest.can_supply(ExecutionPlatform::Oci, &training.gpu));
    assert!(!digest.can_supply(ExecutionPlatform::MicroVm, &training.gpu));

    for (reason, count, model, memory, version) in [
        ("model boundary", 1, "A10", 16, "8.0"),
        ("insufficient matching cards", 3, "H100", 70, "9.0"),
        ("memory belongs to another device", 1, "RTX 4090", 70, "8.0"),
        ("compute belongs to another device", 1, "A100", 70, "9.0"),
        ("two-digit version", 1, "H100", 70, "10.0"),
    ] {
        let mut unavailable = training.clone();
        unavailable.gpu = GpuRequest {
            count,
            model: model.to_owned(),
            min_memory_bytes: memory << 30,
            min_compute_capability: version.parse().unwrap(),
        };

        assert!(
            !digest.can_supply(ExecutionPlatform::Oci, &unavailable.gpu),
            "{reason}"
        );
        let result = scheduler
            .prepare_task_leases(coordinator, 30_000, vec![inference.clone(), unavailable])
            .await;
        assert!(
            matches!(result, Err(SchedulerError::InsufficientResources { .. })),
            "{reason}"
        );
        assert_eq!(
            scheduler.snapshot().await?.as_ref(),
            Some(&initial),
            "{reason} leaked capacity"
        );
    }

    let prepared = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![inference, training.clone()])
        .await?;
    assert_eq!(
        prepared.leases[0].gpu_device_ids,
        ["gpu-b"],
        "smallest sufficient card"
    );
    assert_eq!(prepared.leases[1].gpu_device_ids, ["gpu-a", "gpu-d"]);

    // The coordinator still sees the earlier digest, but the worker has leased both H100s.
    let stale = scheduler
        .prepare_task_leases(coordinator, 30_000, vec![training])
        .await;
    assert!(matches!(
        stale,
        Err(SchedulerError::InsufficientResources { .. })
    ));

    Ok(())
}

/// A general request must leave the only card of the required model for a later task.
#[tokio::test]
async fn gpu_batch_preserves_the_only_matching_model() -> anyhow::Result<()> {
    let (scheduler, _dir) = make_scheduler().await;
    let slots = (1..=2).map(|id| SlotSpec::new(id, SlotCapacity::new(500, 512 << 20)));
    let devices = [
        GpuDeviceSpec::new("gpu-a", 0, None, None, "A10", 24 << 30),
        GpuDeviceSpec::new("gpu-b", 1, None, None, "H100", 80 << 30),
    ];
    scheduler.init_resources(slots, devices).await?;

    let any = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        execution_assignment: None,
        cpu_millis: 250,
        memory_bytes: 128 << 20,
        gpu: GpuRequest::count(1),
    };
    let mut specific = any.clone();
    specific.task_id = Uuid::new_v4();
    specific.gpu.model = "A10".to_owned();

    let prepared = scheduler
        .prepare_task_leases(Uuid::new_v4(), 30_000, vec![any, specific])
        .await?;

    assert_eq!(prepared.leases[0].gpu_device_ids, ["gpu-b"]);
    assert_eq!(prepared.leases[1].gpu_device_ids, ["gpu-a"]);
    Ok(())
}

/// Both GPUs meet the memory minimum, but only the smaller card meets
/// the compute minimum. This makes the first choice matter for the batch.
async fn overlapping_gpu_requests(
    scheduler: &Scheduler,
) -> anyhow::Result<(TaskLeaseIntent, TaskLeaseIntent)> {
    let slots = (1..=2).map(|id| SlotSpec::new(id, SlotCapacity::new(500, 512 << 20)));
    let mut rtx = GpuDeviceSpec::new("rtx", 0, None, None, "RTX 4090", 24 << 30);
    rtx.capabilities.compute_capability = "8.9".parse().unwrap();
    let mut a100 = GpuDeviceSpec::new("a100", 1, None, None, "A100", 80 << 30);
    a100.capabilities.compute_capability = "8.0".parse().unwrap();
    scheduler.init_resources(slots, [rtx, a100]).await?;

    let memory = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        execution_assignment: None,
        cpu_millis: 250,
        memory_bytes: 128 << 20,
        gpu: GpuRequest {
            count: 1,
            min_memory_bytes: 16 << 30,
            ..Default::default()
        },
    };
    let compute = TaskLeaseIntent {
        task_id: Uuid::new_v4(),
        gpu: GpuRequest {
            count: 1,
            min_compute_capability: "8.9".parse().unwrap(),
            ..Default::default()
        },
        ..memory.clone()
    };

    Ok((memory, compute))
}

/// Choose both cards before returning leases in the coordinator's original order.
#[tokio::test]
async fn gpu_batch_matches_overlapping_memory_and_compute_requirements() -> anyhow::Result<()> {
    let (scheduler, _dir) = make_scheduler().await;
    let (memory, compute) = overlapping_gpu_requests(&scheduler).await?;
    let coordinator = Uuid::new_v4();

    for intents in [
        vec![memory.clone(), compute.clone()],
        vec![compute.clone(), memory.clone()],
    ] {
        let group = Uuid::new_v4();
        let prepared = scheduler
            .prepare_task_lease_group(coordinator, group, 30_000, intents.clone())
            .await?;

        assert_eq!(prepared.leases.len(), intents.len());
        for (lease, intent) in prepared.leases.iter().zip(intents) {
            let expected = if intent.task_id == compute.task_id {
                "rtx"
            } else {
                "a100"
            };
            assert_eq!(lease.task_id, intent.task_id);
            assert_eq!(lease.gpu_device_ids, [expected]);
        }

        scheduler.abort_task_lease_group(coordinator, group).await?;
    }

    Ok(())
}

/// A later batch cannot move a prepared or committed lease to another
/// compatible card, even when doing so would allow both requests to run.
#[tokio::test]
async fn gpu_matching_preserves_earlier_batches() -> anyhow::Result<()> {
    let (scheduler, _dir) = make_scheduler().await;
    let (memory, compute) = overlapping_gpu_requests(&scheduler).await?;
    let coordinator = Uuid::new_v4();
    let group = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(coordinator, group, 30_000, vec![memory])
        .await?;
    assert_eq!(prepared.leases[0].gpu_device_ids, ["rtx"]);

    let assert_unchanged = async |state: &str| -> anyhow::Result<()> {
        let before = scheduler.snapshot().await?;
        let result = scheduler
            .prepare_task_leases(coordinator, 30_000, vec![compute.clone()])
            .await;

        assert!(
            matches!(result, Err(SchedulerError::InsufficientResources { .. })),
            "the {state} lease must keep the RTX"
        );
        assert_eq!(scheduler.snapshot().await?, before, "changed {state} lease");
        Ok(())
    };

    assert_unchanged("prepared").await?;
    scheduler
        .commit_task_lease_group(group, coordinator, &prepared.leases)
        .await?;
    assert_unchanged("committed").await
}

/// A lease returns the exact GPU IDs that the runtime must bind.
#[tokio::test]
async fn prepare_task_leases_returns_gpu_bindings() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [
                GpuDeviceSpec::new(
                    "gpu-a",
                    0,
                    Some("gpu-a".to_string()),
                    Some("0000:01:00.0".to_string()),
                    "GPU A",
                    16 * 1024 * 1024 * 1024,
                ),
                GpuDeviceSpec::new(
                    "gpu-b",
                    1,
                    Some("gpu-b".to_string()),
                    Some("0000:02:00.0".to_string()),
                    "GPU B",
                    16 * 1024 * 1024 * 1024,
                ),
            ],
        )
        .await
        .unwrap();

    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 100,
                memory_bytes: 128 * 1024 * 1024,
                gpu: GpuRequest::count(2),
            }],
        )
        .await
        .unwrap();

    assert_eq!(prepared.leases.len(), 1);
    assert_eq!(prepared.leases[0].task_id, task_id);
    assert_eq!(prepared.leases[0].slot_ids, vec![1]);
    assert_eq!(
        prepared.leases[0].gpu_device_ids,
        vec!["gpu-a".to_string(), "gpu-b".to_string()]
    );

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert!(
        snapshot
            .gpu_devices
            .iter()
            .all(|device| matches!(device.state, GpuDeviceState::Leased(_)))
    );
}

#[tokio::test]
async fn prepare_task_leases_rejects_missing_resource_request() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots(vec![SlotSpec::new(
            1,
            SlotCapacity::new(500, 512 * 1024 * 1024),
        )])
        .await
        .unwrap();

    let err = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: Uuid::new_v4(),
                cpu_millis: 0,
                memory_bytes: 0,
                gpu: Default::default(),
            }],
        )
        .await
        .expect_err("zero CPU and memory request must fail");

    assert!(
        matches!(err, SchedulerError::InsufficientResources { .. }),
        "unexpected error: {err:?}"
    );
    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
}

#[tokio::test]
async fn commit_task_lease_promotes_resources_to_reserved() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_leases(
            coordinator,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();
    let lease = &prepared.leases[0];

    let snapshot = scheduler
        .commit_task_lease(
            lease.lease_id,
            coordinator,
            task_id,
            &lease.slot_ids,
            &lease.gpu_device_ids,
        )
        .await
        .unwrap();

    assert_eq!(snapshot.version, 2);
    assert!(snapshot.slots.iter().all(|slot| matches!(
        &slot.state,
        SlotState::Reserved(SlotReservation {
            owner,
            task_id: Some(owner_task_id),
            ..
        }) if *owner == scheduler.store_key.to_uuid() && *owner_task_id == task_id
    )));
    assert!(snapshot.gpu_devices.iter().all(|device| matches!(
        &device.state,
        GpuDeviceState::Reserved(GpuDeviceReservation {
            owner,
            task_id: Some(owner_task_id),
            ..
        }) if *owner == scheduler.store_key.to_uuid() && *owner_task_id == task_id
    )));
}

#[tokio::test]
async fn abort_task_leases_releases_prepared_resources() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_leases(
            coordinator,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();
    let lease = &prepared.leases[0];

    let snapshot = scheduler
        .abort_task_leases(
            coordinator,
            vec![AbortTaskLeaseIntent {
                lease_id: lease.lease_id,
                task_id,
            }],
        )
        .await
        .unwrap();

    assert_eq!(snapshot.version, 2);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
    assert!(
        snapshot
            .gpu_devices
            .iter()
            .all(|device| matches!(device.state, GpuDeviceState::Free))
    );
}

#[tokio::test]
async fn prepare_task_lease_group_consumes_capacity() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
            ],
        )
        .await
        .unwrap();

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 1);
    assert!(snapshot.slots.iter().all(|slot| matches!(
        &slot.state,
        SlotState::Leased(LeaseReservation {
            coordinator_node_id,
            group_id: Some(lease_group_id),
            ..
        }) if *coordinator_node_id == coordinator && *lease_group_id == group_id
    )));

    let err = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: Uuid::new_v4(),
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: Default::default(),
            }],
        )
        .await
        .expect_err("group leases should consume capacity");

    match err {
        SchedulerError::InsufficientResources { snapshot, .. } => {
            assert_eq!(snapshot.version, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn prepare_task_lease_group_replaces_stale_same_group_leases() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let first_task = Uuid::new_v4();
    let first = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: first_task,
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();

    let second_task = Uuid::new_v4();
    let second = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: second_task,
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();

    assert_ne!(first.leases[0].lease_id, second.leases[0].lease_id);
    assert_eq!(second.leases[0].task_id, second_task);
    assert_eq!(second.leases[0].gpu_device_ids, vec!["gpu-a".to_string()]);

    let err = scheduler
        .commit_task_lease_group(group_id, coordinator, &first.leases)
        .await
        .expect_err("superseded group leases must not commit");
    match err {
        SchedulerError::LeaseGroupMismatch { snapshot, .. } => {
            assert_eq!(snapshot.version, 2);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let snapshot = scheduler
        .commit_task_lease_group(group_id, coordinator, &second.leases)
        .await
        .unwrap();
    assert_eq!(snapshot.version, 3);
    assert!(matches!(
        &snapshot.slots[0].state,
        SlotState::Reserved(SlotReservation {
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
            ..
        }) if *task_id == second_task && *reservation_group_id == group_id
    ));
    assert!(matches!(
        &snapshot.gpu_devices[0].state,
        GpuDeviceState::Reserved(GpuDeviceReservation {
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
            ..
        }) if *task_id == second_task && *reservation_group_id == group_id
    ));
}

#[tokio::test]
async fn prepare_exact_task_lease_group_replaces_stale_same_group_leases() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let first_task = Uuid::new_v4();
    let first = scheduler
        .prepare_exact_task_lease_group(
            0,
            coordinator,
            group_id,
            30_000,
            vec![ExactTaskLeaseIntent {
                task_id: first_task,
                slot_ids: vec![1],
                gpu_device_ids: vec!["gpu-a".to_string()],
            }],
        )
        .await
        .unwrap();

    let second_task = Uuid::new_v4();
    let second = scheduler
        .prepare_exact_task_lease_group(
            1,
            coordinator,
            group_id,
            30_000,
            vec![ExactTaskLeaseIntent {
                task_id: second_task,
                slot_ids: vec![1],
                gpu_device_ids: vec!["gpu-a".to_string()],
            }],
        )
        .await
        .unwrap();

    assert_ne!(first.leases[0].lease_id, second.leases[0].lease_id);
    assert_eq!(second.leases[0].task_id, second_task);
    assert_eq!(second.leases[0].gpu_device_ids, vec!["gpu-a".to_string()]);

    let snapshot = scheduler
        .commit_task_lease_group(group_id, coordinator, &second.leases)
        .await
        .unwrap();
    assert_eq!(snapshot.version, 3);
    assert!(matches!(
        &snapshot.slots[0].state,
        SlotState::Reserved(SlotReservation {
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
            ..
        }) if *task_id == second_task && *reservation_group_id == group_id
    ));
    assert!(matches!(
        &snapshot.gpu_devices[0].state,
        GpuDeviceState::Reserved(GpuDeviceReservation {
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
            ..
        }) if *task_id == second_task && *reservation_group_id == group_id
    ));
}

#[tokio::test]
async fn abort_task_lease_group_releases_all_resources() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: Uuid::new_v4(),
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();

    let snapshot = scheduler
        .abort_task_lease_group(coordinator, group_id)
        .await
        .unwrap();

    assert_eq!(snapshot.version, 2);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
    assert!(
        snapshot
            .gpu_devices
            .iter()
            .all(|device| matches!(device.state, GpuDeviceState::Free))
    );
}

#[tokio::test]
async fn abort_task_lease_group_releases_committed_group_resources() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: Uuid::new_v4(),
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: GpuRequest::count(1),
            }],
        )
        .await
        .unwrap();
    scheduler
        .commit_task_lease_group(group_id, coordinator, &prepared.leases)
        .await
        .unwrap();

    let snapshot = scheduler
        .abort_task_lease_group(coordinator, group_id)
        .await
        .unwrap();

    assert_eq!(snapshot.version, 3);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
    assert!(
        snapshot
            .gpu_devices
            .iter()
            .all(|device| matches!(device.state, GpuDeviceState::Free))
    );
}

#[tokio::test]
async fn commit_task_lease_group_promotes_resources_to_group_reservations() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_resources(
            [
                SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
                SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
            ],
            [GpuDeviceSpec::new(
                "gpu-a",
                0,
                Some("gpu-a".to_string()),
                Some("0000:01:00.0".to_string()),
                "GPU A",
                16 * 1024 * 1024 * 1024,
            )],
        )
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let cpu_task = Uuid::new_v4();
    let gpu_task = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: cpu_task,
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: gpu_task,
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: GpuRequest::count(1),
                },
            ],
        )
        .await
        .unwrap();

    let snapshot = scheduler
        .commit_task_lease_group(group_id, coordinator, &prepared.leases)
        .await
        .unwrap();

    assert_eq!(snapshot.version, 2);
    assert!(snapshot.slots.iter().all(|slot| matches!(
        &slot.state,
        SlotState::Reserved(SlotReservation {
            owner,
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
        }) if *owner == scheduler.store_key.to_uuid()
            && *reservation_group_id == group_id
            && (*task_id == cpu_task || *task_id == gpu_task)
    )));
    assert!(snapshot.gpu_devices.iter().all(|device| matches!(
        &device.state,
        GpuDeviceState::Reserved(GpuDeviceReservation {
            owner,
            task_id: Some(task_id),
            group_id: Some(reservation_group_id),
        }) if *owner == scheduler.store_key.to_uuid()
            && *reservation_group_id == group_id
            && *task_id == gpu_task
    )));
}

#[tokio::test]
async fn commit_task_lease_group_rejects_partial_group() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
            ],
        )
        .await
        .unwrap();

    let err = scheduler
        .commit_task_lease_group(group_id, coordinator, &prepared.leases[..1])
        .await
        .expect_err("partial group commit should fail");

    match err {
        SchedulerError::LeaseGroupMismatch {
            group_id: failed_group_id,
            snapshot,
        } => {
            assert_eq!(failed_group_id, group_id);
            assert_eq!(snapshot.version, 1);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 1);
    assert!(snapshot.slots.iter().all(|slot| matches!(
        &slot.state,
        SlotState::Leased(LeaseReservation {
            group_id: Some(lease_group_id),
            ..
        }) if *lease_group_id == group_id
    )));
}

#[tokio::test]
async fn reap_expired_leases_releases_prepared_group() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([
            SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024)),
            SlotSpec::new(2, SlotCapacity::new(500, 512 * 1024 * 1024)),
        ])
        .await
        .unwrap();

    let prepared = scheduler
        .prepare_task_lease_group(
            Uuid::new_v4(),
            Uuid::new_v4(),
            0,
            vec![
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
                TaskLeaseIntent {
                    execution_assignment: None,
                    task_id: Uuid::new_v4(),
                    cpu_millis: 500,
                    memory_bytes: 512 * 1024 * 1024,
                    gpu: Default::default(),
                },
            ],
        )
        .await
        .unwrap();

    let expired = scheduler.reap_expired_leases().await.unwrap();
    let expired = expired
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
    let expected = prepared
        .leases
        .iter()
        .map(|lease| lease.lease_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(expired, expected);

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 2);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
}

#[tokio::test]
async fn reap_expired_leases_keeps_committed_group_reservations() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))])
        .await
        .unwrap();

    let coordinator = Uuid::new_v4();
    let group_id = Uuid::new_v4();
    let task_id = Uuid::new_v4();
    let prepared = scheduler
        .prepare_task_lease_group(
            coordinator,
            group_id,
            30_000,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id,
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: Default::default(),
            }],
        )
        .await
        .unwrap();
    scheduler
        .commit_task_lease_group(group_id, coordinator, &prepared.leases)
        .await
        .unwrap();

    let expired = scheduler.reap_expired_leases().await.unwrap();
    assert!(expired.is_empty());

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 2);
    assert!(matches!(
        &snapshot.slots[0].state,
        SlotState::Reserved(SlotReservation {
            owner,
            task_id: Some(reserved_task_id),
            group_id: Some(reservation_group_id),
        }) if *owner == scheduler.store_key.to_uuid()
            && *reserved_task_id == task_id
            && *reservation_group_id == group_id
    ));
}

#[tokio::test]
async fn reap_expired_leases_releases_stale_capacity() {
    let (scheduler, _dir) = make_scheduler().await;
    scheduler
        .init_slots([SlotSpec::new(1, SlotCapacity::new(500, 512 * 1024 * 1024))])
        .await
        .unwrap();

    let prepared = scheduler
        .prepare_task_leases(
            Uuid::new_v4(),
            1,
            vec![TaskLeaseIntent {
                execution_assignment: None,
                task_id: Uuid::new_v4(),
                cpu_millis: 500,
                memory_bytes: 512 * 1024 * 1024,
                gpu: Default::default(),
            }],
        )
        .await
        .unwrap();
    let lease = &prepared.leases[0];

    tokio::time::sleep(Duration::from_millis(5)).await;

    let expired = scheduler.reap_expired_leases().await.unwrap();
    assert_eq!(expired, vec![lease.lease_id]);

    let snapshot = scheduler.snapshot().await.unwrap().unwrap();
    assert_eq!(snapshot.version, 2);
    assert!(
        snapshot
            .slots
            .iter()
            .all(|slot| matches!(slot.state, SlotState::Free))
    );
}
