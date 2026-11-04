use super::*;

/// Accepting a live register must remove its earlier local deletion metadata.
#[tokio::test]
async fn merge_register_clears_tombstone() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    let k = key(1);
    store.apply_tombstone(&k, 42).await.unwrap();
    assert!(!store.exists(&k).unwrap());

    let reg = {
        let current = None;
        <Adapter as RegAdapter>::upsert_reg(current, &actor(1), "hello".to_string())
    };
    store.merge_register(&k, &reg).await.unwrap();

    assert!(store.exists(&k).unwrap());
    let (_actives, tombs) = store.load_all().unwrap();
    assert!(tombs.is_empty());
}

/// Stale deletions must not roll back the tombstone sequence stored on disk or in the tree.
#[tokio::test]
async fn apply_tombstone_uses_monotonic_ts_in_mst() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let k = key(1);

    // First a higher remote ts arrives
    store.apply_tombstone(&k, 100).await.unwrap();
    let root_after_high = store.root_hex().await.unwrap();
    // Then a stale lower ts arrives
    store.apply_tombstone(&k, 10).await.unwrap();
    let root_after_lower = store.root_hex().await.unwrap();

    // Disk must hold 100, and MST leaf must also be 100 (not 10)
    let (_, tombs) = store.load_all().unwrap();
    assert_eq!(tombs[0].1.sequence, 100);
    assert_eq!(root_after_high, root_after_lower);
    store.apply_tombstone(&k, 10).await.unwrap();
    let root_after = store.root_hex().await.unwrap();
    assert_eq!(root_after_lower, root_after);
}

/// An older prune frontier must not make already forgotten deletions acceptable again.
#[test]
fn tombstone_prune_frontier_advances_monotonically() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));

    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 0);

    store.advance_tombstone_prune_frontier(&origin, 9).unwrap();
    store.advance_tombstone_prune_frontier(&origin, 3).unwrap();

    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 9);
}

/// A local deletion below the prune frontier must not recreate a forgotten tombstone.
#[tokio::test]
async fn apply_tombstone_ignores_pruned_local_sequence() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(1));
    let k = key(1);

    store.advance_tombstone_prune_frontier(&origin, 10).unwrap();
    let change_clock_before = store.change_clock();

    store.apply_tombstone(&k, 10).await.unwrap();

    assert!(!store.has_tombstone(&k).unwrap());
    assert_eq!(store.change_clock(), change_clock_before);

    store.apply_tombstone(&k, 11).await.unwrap();
    let (_actives, tombs) = store.load_all().unwrap();

    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].0, k);
    assert_eq!(tombs[0].1.sequence, 11);
    assert_eq!(tombs[0].1.origin_actor, origin);
}

/// Remote deltas must respect prune frontiers while still accepting newer deletions.
#[tokio::test]
async fn delta_tombstone_ignores_pruned_remote_sequence() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let k = key(1);

    store.advance_tombstone_prune_frontier(&origin, 7).unwrap();

    let stale_tombstone = TombstoneRecord::new(7, origin.clone(), 0);
    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(k, stale_tombstone)])
        .await
        .unwrap();

    assert!(!store.has_tombstone(&k).unwrap());

    let fresh_tombstone = TombstoneRecord::new(8, origin.clone(), 0);
    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(k, fresh_tombstone)])
        .await
        .unwrap();
    let (_actives, tombs) = store.load_all().unwrap();

    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].0, k);
    assert_eq!(tombs[0].1.sequence, 8);
    assert_eq!(tombs[0].1.origin_actor, origin);
    assert!(tombs[0].1.observed_at_unix_ms > 0);
}

/// A peer frontier must remove covered local tombstones and repair the synchronization root.
#[tokio::test]
async fn applying_remote_prune_frontier_prunes_matching_local_tombstones() {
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
                (key(3), TombstoneRecord::new(3, origin.clone(), 30)),
            ],
        )
        .await
        .unwrap();
    let root_before = store.root_hex().await.unwrap();

    let pruned = store
        .apply_tombstone_prune_frontiers(vec![(origin.clone(), 2)])
        .await
        .unwrap();
    let root_after = store.root_hex().await.unwrap();
    let (_actives, mut tombs) = store.load_all().unwrap();
    tombs.sort_by_key(|(key, _)| *key);

    assert_eq!(pruned, 2);
    assert_eq!(store.tombstone_prune_frontier(&origin).unwrap(), 2);
    assert_eq!(
        store.load_tombstone_prune_frontiers().unwrap(),
        vec![(origin.clone(), 2)]
    );
    assert_eq!(tombs.len(), 1);
    assert_eq!(tombs[0].0, key(3));
    assert_ne!(root_before, root_after);

    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![(key(1), TombstoneRecord::new(2, origin.clone(), 0))],
        )
        .await
        .unwrap();
    assert!(!store.has_tombstone(&key(1)).unwrap());
}

/// Repeated frontiers do nothing while newer frontiers still remove covered tombstones.
#[tokio::test]
async fn remote_prune_frontiers_ignore_known_sequences_and_apply_newer_ones() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let repeated_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let advancing_origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(3));

    store
        .apply_delta_chunk_update_mst(
            Vec::new(),
            vec![
                (key(1), TombstoneRecord::new(1, repeated_origin.clone(), 10)),
                (key(2), TombstoneRecord::new(3, repeated_origin.clone(), 20)),
                (
                    key(3),
                    TombstoneRecord::new(2, advancing_origin.clone(), 30),
                ),
            ],
        )
        .await
        .unwrap();

    assert_eq!(
        store
            .apply_tombstone_prune_frontiers(vec![(repeated_origin.clone(), 1)])
            .await
            .unwrap(),
        1
    );
    let root_before_second_apply = store.root_hex().await.unwrap();
    let change_clock_before_second_apply = store.change_clock();

    assert_eq!(
        store
            .apply_tombstone_prune_frontiers(vec![
                (repeated_origin.clone(), 1),
                (advancing_origin.clone(), 2),
            ])
            .await
            .unwrap(),
        1
    );
    assert_eq!(store.tombstone_prune_frontier(&repeated_origin).unwrap(), 1);
    assert_eq!(
        store.tombstone_prune_frontier(&advancing_origin).unwrap(),
        2
    );
    assert!(store.has_tombstone(&key(2)).unwrap());
    assert!(!store.has_tombstone(&key(3)).unwrap());
    assert_ne!(store.root_hex().await.unwrap(), root_before_second_apply);
    assert!(store.change_clock() > change_clock_before_second_apply);

    let root_before_noop = store.root_hex().await.unwrap();
    let change_clock_before_noop = store.change_clock();
    assert_eq!(
        store
            .apply_tombstone_prune_frontiers(vec![(repeated_origin, 1), (advancing_origin, 2),])
            .await
            .unwrap(),
        0
    );
    assert_eq!(store.root_hex().await.unwrap(), root_before_noop);
    assert_eq!(store.change_clock(), change_clock_before_noop);
}
