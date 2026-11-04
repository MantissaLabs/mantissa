use super::*;

/// Committed cleanup must invalidate roots and caches even when the following rebuild fails.
#[tokio::test]
async fn failed_cleanup_rebuild_blocks_stale_roots_and_recovers() {
    for operation in ["gc", "frontier", "purge"] {
        let (_dir, db) = temp_db();
        let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(db.clone(), actor(1)).unwrap();
        store
            .upsert_many([
                (key(1), "removed".to_string()),
                (key(2), "retained".to_string()),
            ])
            .await
            .unwrap();
        let sequence = if operation == "purge" {
            0
        } else {
            store.remove(&key(1)).await.unwrap()
        };
        let original = store.get_reg(&key(2)).unwrap().unwrap();
        let clock_before = store.change_clock();

        // A malformed surviving row makes rebuilding fail after cleanup commits its deletion.
        let transaction = db.begin_write().unwrap();
        {
            let mut values = transaction.open_table(TestTables::values()).unwrap();
            values
                .insert(key(2).as_ref(), b"invalid register".as_slice())
                .unwrap();
        }
        transaction.commit().unwrap();

        let result = match operation {
            "gc" => store
                .garbage_collect_tombstones(
                    &tombstone_gc_policy(0, 10),
                    tombstone_gc_barrier(u64::MAX),
                    u64::MAX,
                )
                .await
                .map(|_| ()),
            "frontier" => store
                .apply_tombstone_prune_frontiers(vec![(actor(1).as_bytes().to_vec(), sequence)])
                .await
                .map(|_| ()),
            "purge" => store.purge_local(&key(1)).await,
            _ => unreachable!(),
        };

        if operation == "purge" {
            assert!(result.is_ok(), "local purge must defer tree reconstruction");
        } else {
            assert!(
                result.is_err(),
                "{operation} must report the failed rebuild"
            );
        }
        assert!(store.change_clock() > clock_before);
        assert!(!store.exists(&key(1)).unwrap());
        assert!(!store.has_tombstone(&key(1)).unwrap());
        assert!(store.root_hex().await.is_err());
        assert!(store.root_digest().await.is_err());
        assert!(store.root_digest_at_version(2).await.is_err());
        assert!(store.page_range_summary().await.is_err());
        assert!(store.page_range_summary_at_version(2).await.is_err());
        assert!(
            store
                .row_digests_for_ranges(&[key_range(1, 2)], 1)
                .await
                .is_err()
        );
        assert!(
            store
                .export_page_ranges_delta_filtered(&[key_range(1, 2)], &[], 1)
                .await
                .is_err()
        );
        assert!(store.upsert(&key(3), "later".to_string()).await.is_err());
        assert!(!store.exists(&key(3)).unwrap());

        let transaction = db.begin_write().unwrap();
        {
            let mut values = transaction.open_table(TestTables::values()).unwrap();
            values
                .insert(
                    key(2).as_ref(),
                    Adapter::encode_reg(&original).unwrap().as_slice(),
                )
                .unwrap();
        }
        transaction.commit().unwrap();

        // A retry with nothing left to prune must still repair the invalid index.
        store
            .garbage_collect_tombstones(
                &tombstone_gc_policy(0, 10),
                tombstone_gc_barrier(u64::MAX),
                u64::MAX,
            )
            .await
            .unwrap();
        let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(db, actor(1)).unwrap();
        assert_eq!(
            store.root_digest().await.unwrap(),
            reopened.root_digest().await.unwrap()
        );
        assert_eq!(
            store.get_snapshot(&key(2)).unwrap().unwrap().as_slice(),
            &["retained".to_string()]
        );
    }
}

/// Cancelling a writer after commit must not hide new rows behind the old MST or cache clock.
#[tokio::test]
async fn cancelled_index_update_is_repaired_before_serving_roots() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    store.upsert(&key(1), "first".to_string()).await.unwrap();
    let clock_before = store.change_clock();
    let tree = store.mst.read().await;
    let row_key = key(2);
    let mut write = Box::pin(store.upsert(&row_key, "second".to_string()));
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());

    assert!(std::future::Future::poll(write.as_mut(), &mut context).is_pending());
    assert!(store.exists(&row_key).unwrap());
    assert!(store.change_clock() > clock_before);
    drop(write);
    drop(tree);

    let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    assert_eq!(
        store.root_digest().await.unwrap(),
        reopened.root_digest().await.unwrap()
    );
}

/// Dropping a delta session must leave its committed rows available to the next root reader.
#[tokio::test]
async fn dropped_delta_session_repairs_its_committed_rows() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    store.upsert(&key(1), "first".to_string()).await.unwrap();
    let session = store.begin_delta_apply().await;

    session
        .apply_chunk(
            vec![(key(2), concurrent_reg(&[(1, 1, "second")]))],
            Vec::new(),
        )
        .unwrap();
    drop(session);

    let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    assert_eq!(
        store.root_digest().await.unwrap(),
        reopened.root_digest().await.unwrap()
    );
}

/// An uncertain commit must invalidate the cached root even when the write returns an error.
#[tokio::test]
async fn failed_commit_blocks_cached_roots() {
    let fail_sync = Arc::new(AtomicBool::new(false));
    let backend = Arc::new(InMemoryBackend::default());
    let backend_fail_sync = fail_sync.clone();
    let db = crate::database::Database::with_backend_factory(
        move || {
            Ok(FaultInjectingBackend {
                inner: backend.clone(),
                fail_sync: backend_fail_sync.clone(),
                ..Default::default()
            })
        },
        1 << 20,
    )
    .unwrap();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(Arc::new(db), actor(1)).unwrap();
    store.upsert(&key(1), "first".to_string()).await.unwrap();
    store.root_digest().await.unwrap();
    let clock_before = store.change_clock();

    fail_sync.store(true, Ordering::Relaxed);
    assert!(
        store
            .upsert(&key(2), "uncertain".to_string())
            .await
            .is_err()
    );

    assert!(store.change_clock() > clock_before);
    assert!(store.root_digest().await.is_err());
    assert!(store.page_range_summary().await.is_err());
    assert!(store.load_all().is_err());
    assert!(store.get_snapshot(&key(1)).is_err());
    assert!(store.advance_tombstone_prune_frontier(&[], 1).is_err());
}

/// One failed commit must invalidate every domain and recover through their existing handles.
#[tokio::test]
async fn commit_failure_recovers_all_domains_without_recreating_stores() {
    let fail_sync = Arc::new(AtomicBool::new(false));
    let db = database_with_storage_faults(Arc::default(), fail_sync.clone(), 1 << 20);
    let first: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    let second: CrdtMstStore<Adapter, XXHash128, SecondDomainTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    first.upsert(&key(1), "first".to_string()).await.unwrap();
    second.upsert(&key(3), "other".to_string()).await.unwrap();
    first.root_digest().await.unwrap();
    let second_root = second.root_digest().await.unwrap();
    let second_clock = second.change_clock();

    fail_sync.store(true, Ordering::Release);
    assert!(
        first
            .upsert(&key(2), "uncertain".to_string())
            .await
            .is_err()
    );
    fail_sync.store(false, Ordering::Release);

    assert!(second.change_clock() > second_clock);
    assert!(!first.mst_matches_storage());
    assert!(!second.mst_matches_storage());
    assert_eq!(second.root_digest().await.unwrap(), second_root);
    assert!(second.mst_matches_storage());
    first.root_digest().await.unwrap();
    assert!(first.mst_matches_storage());

    first.upsert(&key(4), "resumed".to_string()).await.unwrap();
    let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    assert_eq!(
        first.root_digest().await.unwrap(),
        reopened.root_digest().await.unwrap()
    );
    assert_eq!(
        first.get_snapshot(&key(4)).unwrap().unwrap().as_slice(),
        &["resumed".to_string()]
    );
}

/// A rebuild read before recovery must not be stamped as current after its delayed installation.
#[tokio::test]
async fn recovery_during_index_install_requires_a_new_rebuild() {
    let fail_sync = Arc::new(AtomicBool::new(false));
    let db = database_with_storage_faults(Arc::default(), fail_sync.clone(), 1 << 20);
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    let other: CrdtMstStore<Adapter, XXHash128, SecondDomainTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    store.upsert(&key(1), "retained".to_string()).await.unwrap();
    other.upsert(&key(2), "other".to_string()).await.unwrap();
    let expected = store.root_digest().await.unwrap();
    let tree = store.mst.read().await;
    let mut rebuild = Box::pin(store.rebuild_mst_from_disk());
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    assert!(std::future::Future::poll(rebuild.as_mut(), &mut context).is_pending());

    fail_sync.store(true, Ordering::Release);
    assert!(
        other
            .upsert(&key(3), "uncertain".to_string())
            .await
            .is_err()
    );
    fail_sync.store(false, Ordering::Release);
    other.root_digest().await.unwrap();
    drop(tree);
    rebuild.await.unwrap();

    assert!(!store.mst_matches_storage());
    assert_eq!(store.root_digest().await.unwrap(), expected);
    assert!(store.mst_matches_storage());
}

/// Writes through a reopened store must include older durable rows in its repaired index.
#[tokio::test]
async fn reopened_store_write_preserves_existing_root_entries() {
    let (_dir, db) = temp_db();
    let first: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();
    first.upsert(&key(1), "first".to_string()).await.unwrap();
    let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db.clone(), actor(1)).unwrap();

    reopened
        .upsert(&key(2), "second".to_string())
        .await
        .unwrap();

    let complete: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    assert_eq!(
        reopened.root_digest().await.unwrap(),
        complete.root_digest().await.unwrap()
    );
}

/// Repair must use the configured hasher so rebuilding does not change valid sync roots.
#[tokio::test]
async fn rebuild_preserves_configured_hasher() {
    #[derive(Clone, Default)]
    struct SeededHasher(u8);

    impl<T: Hash> MstHasher<16, T> for SeededHasher {
        /// Makes the test hasher's non-default state visible in both keys and row digests.
        fn hash(&self, value: &T) -> merkle_search_tree::digest::Digest<16> {
            let digest = MstHasher::<16, T>::hash(&XXHash128, value);
            let mut bytes: [u8; 16] = digest.as_ref().try_into().unwrap();
            bytes[0] ^= self.0;
            merkle_search_tree::digest::Digest::new(bytes)
        }
    }

    let (_dir, db) = temp_db();
    let hasher = SeededHasher(42);
    let store = CrdtMstStore::<Adapter, SeededHasher, TestTables>::builder(db, actor(1))
        .with_hasher(hasher.clone())
        .build()
        .unwrap();
    store.upsert(&key(1), "retained".to_string()).await.unwrap();
    let mut expected = Builder::default().with_hasher(hasher).build();
    expected.upsert(
        key(1),
        &Entry::Active(store.get_snapshot(&key(1)).unwrap().unwrap()),
    );
    let expected_root: [u8; 16] = expected.root_hash().as_ref().try_into().unwrap();

    assert_eq!(store.root_digest().await.unwrap(), expected_root);
    store.rebuild_mst_from_disk().await.unwrap();

    assert_eq!(store.root_digest().await.unwrap(), expected_root);
}

/// Returns read errors even when a snapshot visitor has already processed earlier rows.
#[tokio::test]
async fn snapshot_scan_propagates_storage_read_errors() {
    let fail_reads = Arc::new(AtomicBool::new(false));
    let backend = Arc::new(InMemoryBackend::default());
    let backend_fail_reads = fail_reads.clone();
    let db = crate::database::Database::with_backend_factory(
        move || {
            Ok(FaultInjectingBackend {
                inner: backend.clone(),
                fail_reads: backend_fail_reads.clone(),
                ..Default::default()
            })
        },
        0,
    )
    .unwrap();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(Arc::new(db), actor(1)).unwrap();

    // Large rows require further page reads after the first callback enables failures.
    let entries = (1..=32u8).map(|n| (key(n), "v".repeat(4096)));
    store.upsert_many(entries).await.unwrap();

    let mut visited = 0;
    let result = store.for_each_snapshot(|_, _| {
        visited += 1;
        fail_reads.store(true, Ordering::Relaxed);
    });

    assert!(
        visited > 0 && visited < 32,
        "scan must fail after yielding some rows"
    );
    let error = result.expect_err("partial scan must return the backend read failure");
    assert!(error.to_string().contains("injected storage read failure"));
}
