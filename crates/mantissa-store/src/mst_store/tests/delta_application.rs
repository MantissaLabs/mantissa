use super::*;

/// A stale incoming deletion must not lower the sequence already represented by the tree.
#[tokio::test]
async fn apply_delta_chunk_update_mst_keeps_newer_local_tombstone() {
    let (_local_dir, local_db) = temp_db();
    let (_remote_dir, remote_db) = temp_db();
    let local: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(local_db, actor(1)).unwrap();
    let remote: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(remote_db, actor(2)).unwrap();
    let tomb_key = key(1);

    // Give the local store a newer tombstone sequence than the remote store.
    local.remove(&key(9)).await.unwrap();
    local.remove(&tomb_key).await.unwrap();
    remote.remove(&tomb_key).await.unwrap();

    let root_before = local.root_hex().await.unwrap();
    let remote_ranges = remote.page_range_summary().await.unwrap();
    let (regs, tombs) = remote.export_page_ranges_delta(&remote_ranges).unwrap();

    local
        .apply_delta_chunk_update_mst(regs, tombs)
        .await
        .unwrap();

    let (_, local_tombs) = local.load_all().unwrap();
    let local_ts = local_tombs
        .into_iter()
        .find(|(key, _)| *key == tomb_key)
        .map(|(_, tombstone)| tombstone.sequence)
        .expect("local tombstone present");
    let root_after = local.root_hex().await.unwrap();

    assert_eq!(local_ts, 2);
    assert_eq!(root_before, root_after);
}

/// Repeated register deltas must leave the change clock unchanged for cached readers.
#[tokio::test]
async fn apply_delta_chunk_update_mst_skips_duplicate_register_rows() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let k = key(1);
    let reg = concurrent_reg(&[(2, 1, "same")]);

    store
        .apply_delta_chunk_update_mst(vec![(k, reg.clone())], Vec::new())
        .await
        .unwrap();

    let root_before = store.root_hex().await.unwrap();
    let change_clock_before = store.change_clock();
    store
        .apply_delta_chunk_update_mst(vec![(k, reg)], Vec::new())
        .await
        .unwrap();

    assert_eq!(store.root_hex().await.unwrap(), root_before);
    assert_eq!(store.change_clock(), change_clock_before);
}

/// Repeated tombstone deltas must leave the change clock unchanged for cached readers.
#[tokio::test]
async fn apply_delta_chunk_update_mst_skips_duplicate_tombstone_rows() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let origin = <Adapter as RegAdapter>::actor_to_bytes(&actor(2));
    let tombstone = TombstoneRecord::new(3, origin, 0);
    let k = key(1);

    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(k, tombstone.clone())])
        .await
        .unwrap();

    let root_before = store.root_hex().await.unwrap();
    let change_clock_before = store.change_clock();
    store
        .apply_delta_chunk_update_mst(Vec::new(), vec![(k, tombstone)])
        .await
        .unwrap();

    assert_eq!(store.root_hex().await.unwrap(), root_before);
    assert_eq!(store.change_clock(), change_clock_before);
}

/// A merge must retain register metadata changes even when the visible snapshot is unchanged.
#[tokio::test]
async fn apply_delta_chunk_update_mst_keeps_register_metadata_changes() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let k = key(1);

    store
        .apply_delta_chunk_update_mst(vec![(k, concurrent_reg(&[(1, 1, "same")]))], Vec::new())
        .await
        .unwrap();
    let root_before = store.root_hex().await.unwrap();
    let change_clock_before = store.change_clock();

    store
        .apply_delta_chunk_update_mst(vec![(k, concurrent_reg(&[(2, 1, "same")]))], Vec::new())
        .await
        .unwrap();
    let reg = store.get_reg(&k).unwrap().unwrap();

    assert_eq!(store.root_hex().await.unwrap(), root_before);
    assert_eq!(store.change_clock(), change_clock_before + 1);
    assert_eq!(reg.entries().len(), 2);
}

/// Completing a streamed session must produce the same root as its source store.
#[tokio::test]
async fn delta_apply_session_commit_rebuilds_once() {
    let (_src_dir, db_src) = temp_db();
    let (_dst_dir, db_dst) = temp_db();
    let src: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db_src, actor(1)).unwrap();
    let dst: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db_dst, actor(2)).unwrap();

    // Populate source
    for n in 1..=4u8 {
        src.upsert(&key(n), format!("v{n}")).await.unwrap();
    }
    src.remove(&key(3)).await.unwrap();
    src.rebuild_mst_from_disk().await.unwrap();

    // Export everything from source
    let want = src.page_range_summary().await.unwrap();
    let (regs, tombs) = src.export_page_ranges_delta(&want).unwrap();

    // Apply via session and commit
    let sess = dst.begin_delta_apply().await;
    sess.apply_chunk(regs, tombs).unwrap();
    sess.commit().await.unwrap();

    // Roots match after commit
    assert_eq!(src.root_hex().await.unwrap(), dst.root_hex().await.unwrap());
}

/// An empty MST over populated Redb state should rebuild before duplicate chunks arrive.
#[tokio::test]
async fn apply_delta_chunk_update_mst_rebuilds_before_multiple_duplicate_chunks() {
    let (_dir, db) = temp_db();
    let src: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    let dst: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(2)).unwrap();

    src.upsert(&key(1), "x".into()).await.unwrap();
    src.upsert(&key(2), "y".into()).await.unwrap();
    src.remove(&key(1)).await.unwrap();
    src.rebuild_mst_from_disk().await.unwrap();

    let want = src.page_range_summary().await.unwrap();
    let (regs, tombs) = src.export_page_ranges_delta(&want).unwrap();
    let change_clock_before = dst.change_clock();

    // Apply the already-durable rows in separate chunks to exercise streamed sync.
    dst.apply_delta_chunk_update_mst(regs, Vec::new())
        .await
        .unwrap();
    dst.apply_delta_chunk_update_mst(Vec::new(), tombs)
        .await
        .unwrap();

    // No finalize call is needed, and duplicate rows do not count as durable changes.
    assert_eq!(src.root_hex().await.unwrap(), dst.root_hex().await.unwrap());
    assert_eq!(dst.change_clock(), change_clock_before);
}
