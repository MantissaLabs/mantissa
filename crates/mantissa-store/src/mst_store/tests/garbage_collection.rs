use super::*;

/// Pruning must remove obsolete leaves and remember their sequences to reject stale deltas.
#[tokio::test]
async fn tombstone_gc_prunes_eligible_rows_and_advances_frontier() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));

    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (key(1), TombstoneRecord::new(1, origin.clone(), 10)),
                (key(2), TombstoneRecord::new(2, origin.clone(), 20)),
                (key(3), TombstoneRecord::new(3, origin.clone(), 50)),
            ],
        )
        .await
        .unwrap();
    let root_before = store.root_hex().await.unwrap();

    let report = store
        .garbage_collect_tombstones(&tombstone_gc_policy(0, 10), tombstone_gc_barrier(30), 100)
        .await
        .unwrap();
    let root_after = store.root_hex().await.unwrap();
    let (_actives, mut tombs) = store.load_all().unwrap();
    tombs.sort_by_key(|(key, _)| *key);

    assert_eq!(
        report,
        StoreGcReport {
            tombstones_scanned: 2,
            tombstones_pruned: 2,
            registers_scanned: 0,
            registers_compacted: 0,
        }
    );
    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].0, key(3));
    assert_eq!(tombs[0].1.sequence, 3);
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 2);
    assert_ne!(root_before, root_after);

    store.rebuild_mst_from_disk().await.unwrap();
    assert_eq!(root_after, store.root_hex().await.unwrap());

    let stale_tombstone = TombstoneRecord::new(2, origin.clone(), 0);
    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(key(1), stale_tombstone)])
        .await
        .unwrap();
    assert!(!store.has_tombstone(&key(1)).unwrap());

    let fresh_tombstone = TombstoneRecord::new(4, origin.clone(), 0);
    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(key(1), fresh_tombstone)])
        .await
        .unwrap();
    assert!(store.has_tombstone(&key(1)).unwrap());
}

/// Both local retention and peer convergence must permit pruning before a deletion is forgotten.
#[tokio::test]
async fn tombstone_gc_respects_retention_and_barrier_boundary() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));

    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (key(1), TombstoneRecord::new(1, origin.clone(), 10)),
                (key(2), TombstoneRecord::new(2, origin.clone(), 20)),
                (key(3), TombstoneRecord::new(3, origin.clone(), 90)),
            ],
        )
        .await
        .unwrap();

    let report = store
        .garbage_collect_tombstones(&tombstone_gc_policy(10, 10), tombstone_gc_barrier(20), 100)
        .await
        .unwrap();
    let (_actives, mut tombs) = store.load_all().unwrap();
    tombs.sort_by_key(|(key, _)| *key);

    assert_eq!(report.tombstones_scanned, 1);
    assert_eq!(report.tombstones_pruned, 1);
    assert_eq!(
        tombs.into_iter().map(|(key, _)| key).collect::<Vec<_>>(),
        vec![key(2), key(3)]
    );
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 1);
}

/// Each pruning pass must respect its work limit while retaining unprocessed tombstones.
#[tokio::test]
async fn tombstone_gc_honors_batch_limit() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));

    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (key(1), TombstoneRecord::new(1, origin.clone(), 10)),
                (key(2), TombstoneRecord::new(2, origin.clone(), 11)),
                (key(3), TombstoneRecord::new(3, origin.clone(), 12)),
            ],
        )
        .await
        .unwrap();

    let report = store
        .garbage_collect_tombstones(&tombstone_gc_policy(0, 2), tombstone_gc_barrier(100), 100)
        .await
        .unwrap();
    let (_actives, mut tombs) = store.load_all().unwrap();
    tombs.sort_by_key(|(key, _)| *key);

    assert_eq!(report.tombstones_scanned, 2);
    assert_eq!(report.tombstones_pruned, 2);
    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].0, key(3));
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 2);
}

/// Compaction must persist the adapter-selected values and update the tree to match them.
#[tokio::test]
async fn register_compaction_rewrites_opt_in_adapter_and_updates_root() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<CompactingAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let compacted_key = key(1);

    store
        .apply_delta_chunk_update_mst(
            vec![(
                compacted_key,
                concurrent_reg(&[(1, 1, "old"), (2, 1, "winner")]),
            )],
            Vec::new(),
        )
        .await
        .unwrap();

    let report = store
        .compact_registers(&mvreg_compaction_policy(1, 10))
        .await
        .unwrap();
    let root_after = store.root_hex().await.unwrap();
    let reg = store.get_reg(&compacted_key).unwrap().unwrap();

    assert_eq!(
        report,
        StoreGcReport {
            tombstones_scanned: 0,
            tombstones_pruned: 0,
            registers_scanned: 1,
            registers_compacted: 1,
        }
    );
    assert_eq!(reg.read_values(), vec!["winner".to_string()]);

    store.rebuild_mst_from_disk().await.unwrap();
    assert_eq!(root_after, store.root_hex().await.unwrap());
}

/// A stale delta must not restore values already removed by register compaction.
#[tokio::test]
async fn register_compaction_absorbs_stale_values() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<CompactingAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let compacted_key = key(1);

    store
        .apply_delta_chunk_update_mst(
            vec![(
                compacted_key,
                concurrent_reg(&[(1, 1, "old"), (2, 1, "winner")]),
            )],
            Vec::new(),
        )
        .await
        .unwrap();
    store
        .compact_registers(&mvreg_compaction_policy(1, 10))
        .await
        .unwrap();

    store
        .apply_delta_chunk_update_mst(
            vec![(compacted_key, concurrent_reg(&[(1, 1, "old")]))],
            Vec::new(),
        )
        .await
        .unwrap();

    let reg = store.get_reg(&compacted_key).unwrap().unwrap();
    assert_eq!(reg.read_values(), vec!["winner".to_string()]);
}

/// Compaction must bound inspected rows so one maintenance pass cannot scan the whole store.
#[tokio::test]
async fn register_compaction_honors_batch_limit() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<CompactingAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    store
        .apply_delta_chunk_update_mst(
            vec![
                (key(1), concurrent_reg(&[(1, 1, "a"), (2, 1, "z")])),
                (key(2), concurrent_reg(&[(1, 1, "b"), (2, 1, "y")])),
            ],
            Vec::new(),
        )
        .await
        .unwrap();

    let report = store
        .compact_registers(&mvreg_compaction_policy(1, 1))
        .await
        .unwrap();
    let first = store.get_reg(&key(1)).unwrap().unwrap();
    let second = store.get_reg(&key(2)).unwrap().unwrap();

    assert_eq!(report.registers_scanned, 1);
    assert_eq!(report.registers_compacted, 1);
    assert_eq!(first.read_values(), vec!["z".to_string()]);
    assert_eq!(second.read_values().len(), 2);
}

/// Adapters without compaction support must retain their registers and synchronization roots.
#[tokio::test]
async fn register_compaction_defaults_to_adapter_noop() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    store
        .apply_delta_chunk_update_mst(
            vec![(key(1), concurrent_reg(&[(1, 1, "a"), (2, 1, "b")]))],
            Vec::new(),
        )
        .await
        .unwrap();

    let report = store
        .compact_registers(&mvreg_compaction_policy(1, 10))
        .await
        .unwrap();
    let reg = store.get_reg(&key(1)).unwrap().unwrap();

    assert_eq!(report.registers_scanned, 1);
    assert_eq!(report.registers_compacted, 0);
    assert_eq!(reg.read_values().len(), 2);
}
