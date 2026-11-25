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

/// Peers can see deletions out of order. GC must keep their trees equal when a peer
/// applies the advertised prune frontier.
#[tokio::test]
async fn tombstone_gc_prunes_in_origin_sequence_order() {
    let (_local_dir, local_db) = temp_db();
    let local: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(local_db, actor(1)).unwrap();
    let (_peer_dir, peer_db) = temp_db();
    let peer: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(peer_db, actor(2)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(3));
    let first_deleted_key = key(2);
    let second_deleted_key = key(1);

    // Both peers saw deletion 2 before deletion 1, reversing their observation times.
    let tombstones = vec![
        (
            second_deleted_key,
            TombstoneRecord::new(2, origin.clone(), 10),
        ),
        (
            first_deleted_key,
            TombstoneRecord::new(1, origin.clone(), 20),
        ),
    ];
    for store in [&local, &peer] {
        store
            .apply_delta_chunk_update_mst(Vec::new(), tombstones.clone())
            .await
            .unwrap();
    }

    // Only deletion 2 is old enough. Advertising a cutoff of 2 would also erase deletion 1.
    let policy = tombstone_gc_policy(0, 1);
    let early_report = local
        .garbage_collect_tombstones(&policy, tombstone_gc_barrier(15), 30)
        .await
        .unwrap();
    peer.apply_tombstone_prune_frontiers(local.load_tombstone_prune_frontiers().unwrap())
        .await
        .unwrap();

    assert_eq!(
        local.root_hex().await.unwrap(),
        peer.root_hex().await.unwrap()
    );
    assert_eq!(early_report.tombstones_pruned, 0);
    assert_eq!(local.tombstone_prune_frontier(&origin).unwrap(), 0);

    // When both are old enough, the one-row batch must prune deletion 1 first.
    let report = local
        .garbage_collect_tombstones(&policy, tombstone_gc_barrier(25), 30)
        .await
        .unwrap();
    peer.apply_tombstone_prune_frontiers(local.load_tombstone_prune_frontiers().unwrap())
        .await
        .unwrap();

    // Check the retained row and the roots after the peer applies the same cutoff.
    assert_eq!(report.tombstones_pruned, 1);
    assert_eq!(local.tombstone_prune_frontier(&origin).unwrap(), 1);
    assert!(!local.has_tombstone(&first_deleted_key).unwrap());
    assert!(local.has_tombstone(&second_deleted_key).unwrap());
    assert_eq!(
        local.root_hex().await.unwrap(),
        peer.root_hex().await.unwrap()
    );
}

/// A recent deletion from one origin must not block older deletions from another.
#[tokio::test]
async fn tombstone_gc_skips_only_the_origin_with_a_recent_deletion() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let waiting_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let eligible_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(3));
    let oldest_sequence_key = key(1);
    let later_sequence_key = key(2);
    let eligible_key = key(3);

    // One origin has a recent deletion ahead of an older one in sequence order.
    // The other origin has only an old deletion.
    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (
                    oldest_sequence_key,
                    TombstoneRecord::new(1, waiting_origin.clone(), 20),
                ),
                (
                    later_sequence_key,
                    TombstoneRecord::new(2, waiting_origin.clone(), 10),
                ),
                (
                    eligible_key,
                    TombstoneRecord::new(1, eligible_origin.clone(), 10),
                ),
            ],
        )
        .await
        .unwrap();

    let report = store
        .garbage_collect_tombstones(&tombstone_gc_policy(0, 2), tombstone_gc_barrier(15), 30)
        .await
        .unwrap();

    // Only the second origin can advance. Both deletions from the first must stay.
    assert_eq!(report.tombstones_pruned, 1);
    assert_eq!(store.tombstone_prune_frontier(&waiting_origin).unwrap(), 0);
    assert_eq!(store.tombstone_prune_frontier(&eligible_origin).unwrap(), 1);
    assert!(store.has_tombstone(&oldest_sequence_key).unwrap());
    assert!(store.has_tombstone(&later_sequence_key).unwrap());
    assert!(!store.has_tombstone(&eligible_key).unwrap());
}

/// An origin that keeps filling the batch must leave room for other origins on later passes.
#[tokio::test]
async fn tombstone_gc_rotates_between_origins_when_a_batch_fills() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let busy_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let quiet_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(3));
    let quiet_key = key(3);
    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (key(1), TombstoneRecord::new(1, busy_origin.clone(), 10)),
                (key(2), TombstoneRecord::new(2, busy_origin.clone(), 10)),
                (quiet_key, TombstoneRecord::new(1, quiet_origin.clone(), 10)),
            ],
        )
        .await
        .unwrap();

    // Each pass can prune one deletion, and all three are old enough.
    let policy = tombstone_gc_policy(0, 1);
    let barrier = tombstone_gc_barrier(20);

    store
        .garbage_collect_tombstones(&policy, barrier, 30)
        .await
        .unwrap();
    assert_eq!(store.tombstone_prune_frontier(&busy_origin).unwrap(), 1);
    assert!(store.has_tombstone(&quiet_key).unwrap());

    store
        .garbage_collect_tombstones(&policy, barrier, 30)
        .await
        .unwrap();

    // The second pass gives the quiet origin a turn while the busy origin still has work.
    assert_eq!(store.tombstone_prune_frontier(&quiet_origin).unwrap(), 1);
    assert!(store.has_tombstone(&key(2)).unwrap());

    store
        .garbage_collect_tombstones(&policy, barrier, 30)
        .await
        .unwrap();

    // The third pass wraps back to the busy origin and prunes its remaining deletion.
    assert_eq!(store.tombstone_prune_frontier(&busy_origin).unwrap(), 2);
}

/// On open, replace the old index and reconcile deletes that peers already cover.
#[tokio::test]
async fn tombstone_index_rebuild_recovers_rows_under_a_saved_prune_frontier() {
    let (_dir, db) = temp_db();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let covered_key = key(1);
    let retained_key = key(2);

    // Recreate an older database with a saved cutoff and primary rows on both sides of it.
    {
        let w = db.begin_write().unwrap();
        let old_index = redb::TableDefinition::<&[u8], &[u8]>::new(TestTables::TOMBS_BY_OBSERVED);
        let _ = w.open_table(old_index).unwrap();
        {
            let mut meta = w.open_table(TestTables::meta()).unwrap();
            let frontier = super::super::tombstones::tombstone_prune_frontier_key(&origin);
            meta.insert(frontier.as_str(), 2).unwrap();

            let mut tombstones = w.open_table(TestTables::tombs()).unwrap();
            for (row_key, sequence) in [(covered_key, 1), (retained_key, 3)] {
                let record = TombstoneRecord::new(sequence, origin.clone(), 10);
                let encoded = crate::codec::encode_tombstone_row(&record).unwrap();
                tombstones
                    .insert(row_key.as_ref(), encoded.as_slice())
                    .unwrap();
            }
        }
        w.commit().unwrap();
    }

    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    // Opening the store discards the row covered by the cutoff and leaves the newer row.
    assert!(!store.has_tombstone(&covered_key).unwrap());
    assert!(store.has_tombstone(&retained_key).unwrap());
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 2);

    // A successful GC pass proves the rebuilt index includes the retained row.
    let report = store
        .garbage_collect_tombstones(&tombstone_gc_policy(0, 1), tombstone_gc_barrier(20), 30)
        .await
        .unwrap();

    assert_eq!(report.tombstones_pruned, 1);
    assert!(!store.has_tombstone(&retained_key).unwrap());
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 3);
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
