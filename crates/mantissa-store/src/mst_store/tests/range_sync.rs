use super::*;

/// Binary and displayed roots must identify the same tree for synchronization diagnostics.
#[tokio::test]
async fn root_digest_matches_hex() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    // Mutate so we have a non-empty root
    store.upsert(&key(1), "v1".into()).await.unwrap();
    store.rebuild_mst_from_disk().await.unwrap();

    let s = store.root_hex().await.unwrap(); // string representation from MST
    let d = store.root_digest().await.unwrap(); // raw bytes
    // The MerkleSearchTree's root to_string() is base64 over the raw digest bytes.
    use base64::Engine as _;
    let expect = base64::engine::general_purpose::STANDARD.encode(d);
    assert_eq!(s, expect);
}

/// Range export must include the requested registers and deletion metadata together.
#[tokio::test]
async fn export_page_ranges_delta_optimized() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    // Include both active rows and a tombstone in the exported range.
    for n in 1..=5u8 {
        let k = key(n);
        store.upsert(&k, format!("v{n}")).await.unwrap();
    }
    store.remove(&key(3)).await.unwrap();

    // Build MST so ranges exist
    store.rebuild_mst_from_disk().await.unwrap();

    // Ask for ranges that cover keys 2..4
    let want = vec![PageDigestRange {
        start: <Adapter as RegAdapter>::key_to_bytes(&key(2)),
        end: <Adapter as RegAdapter>::key_to_bytes(&key(4)),
        hash: vec![],
    }];

    let (regs, tombs) = store.export_page_ranges_delta(&want).unwrap();
    let mut reg_keys: Vec<_> = regs.into_iter().map(|(k, _)| k).collect();
    let mut tmb_keys: Vec<_> = tombs.into_iter().map(|(k, _)| k).collect();
    reg_keys.sort();
    tmb_keys.sort();

    assert_eq!(reg_keys, vec![key(2), key(4)]);
    assert_eq!(tmb_keys, vec![key(3)]);
}

/// A sparse semantic difference should advertise only the affected MST interval.
#[tokio::test]
async fn want_computation_minimizes_sparse_difference() {
    let (_source_dir, source_db) = temp_db();
    let (_requester_dir, requester_db) = temp_db();
    let source: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(source_db, actor(1)).unwrap();
    let requester: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(requester_db, actor(2)).unwrap();

    for n in 1..=200u8 {
        source.upsert(&key(n), format!("value-{n}")).await.unwrap();
    }
    let source_ranges = source.page_range_summary().await.unwrap();
    let (registers, tombstones) = source.export_page_ranges_delta(&source_ranges).unwrap();
    requester
        .apply_delta_chunk_update_mst(registers, tombstones)
        .await
        .unwrap();
    assert_eq!(
        source.root_hex().await.unwrap(),
        requester.root_hex().await.unwrap()
    );

    source
        .upsert(&key(100), "changed".to_string())
        .await
        .unwrap();
    let remote_ranges = source.page_range_summary().await.unwrap();
    let local_ranges = requester.page_range_summary().await.unwrap();
    let want = compute_want_from_have(&remote_ranges, &local_ranges).unwrap();
    let have_rows = requester.row_digests_for_ranges(&want, 1).await.unwrap();

    assert!(!want.is_empty());
    assert!(have_rows.len() < 200);

    let (registers, tombstones) = source
        .export_page_ranges_delta_filtered(&want, &have_rows, 1)
        .await
        .unwrap();
    assert_eq!(registers.len(), 1);
    assert!(tombstones.is_empty());
    requester
        .apply_delta_chunk_update_mst(registers, tombstones)
        .await
        .unwrap();
    assert_eq!(
        source.root_hex().await.unwrap(),
        requester.root_hex().await.unwrap()
    );
}

/// An empty requester should still ask for and converge the complete remote tree.
#[tokio::test]
async fn want_computation_preserves_empty_store_bootstrap() {
    let (_source_dir, source_db) = temp_db();
    let (_requester_dir, requester_db) = temp_db();
    let source: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(source_db, actor(1)).unwrap();
    let requester: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(requester_db, actor(2)).unwrap();

    for n in 1..=100u8 {
        source.upsert(&key(n), format!("value-{n}")).await.unwrap();
    }
    let remote_ranges = source.page_range_summary().await.unwrap();
    let local_ranges = requester.page_range_summary().await.unwrap();
    let want = compute_want_from_have(&remote_ranges, &local_ranges).unwrap();
    let have_rows = requester.row_digests_for_ranges(&want, 1).await.unwrap();
    assert!(have_rows.is_empty());

    let (registers, tombstones) = source
        .export_page_ranges_delta_filtered(&want, &have_rows, 1)
        .await
        .unwrap();
    assert_eq!(registers.len(), 100);
    assert!(tombstones.is_empty());
    requester
        .apply_delta_chunk_update_mst(registers, tombstones)
        .await
        .unwrap();
    assert_eq!(
        source.root_hex().await.unwrap(),
        requester.root_hex().await.unwrap()
    );
}

/// Malformed page digests should fail before entering the MST diff implementation.
#[test]
fn want_computation_rejects_invalid_page_digest() {
    let remote = vec![PageDigestRange {
        start: vec![1],
        end: vec![2],
        hash: vec![0; 15],
    }];

    let err = compute_want_from_have(&remote, &[]).unwrap_err();
    assert!(err.to_string().contains("expected 16 bytes"));
}

/// Overlapping requests must not duplicate register or tombstone rows in a delta.
#[tokio::test]
async fn export_overlap_ranges_are_deduped() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    for n in 1..=5u8 {
        store.upsert(&key(n), format!("v{n}")).await.unwrap();
    }
    store.remove(&key(3)).await.unwrap();
    store.rebuild_mst_from_disk().await.unwrap();

    // Two overlapping wants: [2,4] and [3,5]
    let want = vec![
        PageDigestRange {
            start: <Adapter as RegAdapter>::key_to_bytes(&key(2)),
            end: <Adapter as RegAdapter>::key_to_bytes(&key(4)),
            hash: vec![],
        },
        PageDigestRange {
            start: <Adapter as RegAdapter>::key_to_bytes(&key(3)),
            end: <Adapter as RegAdapter>::key_to_bytes(&key(5)),
            hash: vec![],
        },
    ];

    let (regs, tombs) = store.export_page_ranges_delta(&want).unwrap();
    let mut reg_keys: Vec<_> = regs.into_iter().map(|(k, _)| k).collect();
    let mut tmb_keys: Vec<_> = tombs.into_iter().map(|(k, _)| k).collect();
    reg_keys.sort();
    tmb_keys.sort();

    assert_eq!(reg_keys, vec![key(2), key(4), key(5)]);
    assert_eq!(tmb_keys, vec![key(3)]);
}

/// The sorted cursor must preserve selection and filtering for every range shape.
#[tokio::test]
async fn semantic_row_filtering_accepts_unsorted_overlapping_ranges() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    for n in 1..=9u8 {
        store.upsert(&key(n), format!("v{n}")).await.unwrap();
    }
    store.remove(&key(4)).await.unwrap();

    let want = vec![
        key_range(8, 9),
        key_range(5, 6),
        key_range(2, 4),
        key_range(3, 5),
        key_range(2, 3),
    ];

    assert!(
        store
            .row_digests_for_ranges(&[], 1)
            .await
            .unwrap()
            .is_empty()
    );
    let mut have_rows = store.row_digests_for_ranges(&want, 1).await.unwrap();
    let selected_keys: Vec<_> = have_rows.iter().map(|row| row.key.clone()).collect();
    assert_eq!(
        selected_keys,
        (2..=6)
            .chain(8..=9)
            .map(|n| <Adapter as RegAdapter>::key_to_bytes(&key(n)))
            .collect::<Vec<_>>()
    );

    for row in &mut have_rows {
        if row.key == <Adapter as RegAdapter>::key_to_bytes(&key(3))
            || row.key == <Adapter as RegAdapter>::key_to_bytes(&key(4))
        {
            row.digest[0] ^= 0xFF;
        }
    }
    have_rows.retain(|row| row.key != <Adapter as RegAdapter>::key_to_bytes(&key(6)));

    let (registers, tombstones) = store
        .export_page_ranges_delta_filtered(&want, &have_rows, 1)
        .await
        .unwrap();
    let mut register_keys: Vec<_> = registers.into_iter().map(|(row_key, _)| row_key).collect();
    let mut tombstone_keys: Vec<_> = tombstones.into_iter().map(|(row_key, _)| row_key).collect();
    register_keys.sort();
    tombstone_keys.sort();

    assert_eq!(register_keys, vec![key(3), key(6)]);
    assert_eq!(tombstone_keys, vec![key(4)]);
}

/// Filtered exports should omit semantic matches while retaining every required row kind.
#[tokio::test]
async fn filtered_delta_exports_only_missing_or_different_rows() {
    let (_source_dir, source_db) = temp_db();
    let (_requester_dir, requester_db) = temp_db();
    let source: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(source_db, actor(1)).unwrap();
    let requester: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(requester_db, actor(2)).unwrap();

    source.upsert(&key(1), "same".into()).await.unwrap();
    requester.upsert(&key(1), "same".into()).await.unwrap();
    source.upsert(&key(2), "remote".into()).await.unwrap();
    requester.upsert(&key(2), "local".into()).await.unwrap();
    source.upsert(&key(3), "deleted".into()).await.unwrap();
    source.remove(&key(3)).await.unwrap();
    source.upsert(&key(4), "missing".into()).await.unwrap();
    source.upsert(&key(5), "deleted".into()).await.unwrap();
    source.remove(&key(5)).await.unwrap();
    requester.upsert(&key(5), "deleted".into()).await.unwrap();
    requester.remove(&key(5)).await.unwrap();

    let source_ranges = source.page_range_summary().await.unwrap();
    let (_, source_tombstones) = source.export_page_ranges_delta(&source_ranges).unwrap();
    let matching_tombstone = source_tombstones
        .into_iter()
        .find(|(row_key, _)| *row_key == key(3))
        .unwrap();
    requester
        .apply_delta_chunk_update_mst(Vec::new(), vec![matching_tombstone])
        .await
        .unwrap();

    let requester_rows = requester
        .row_digests_for_ranges(&source_ranges, 1)
        .await
        .unwrap();
    let (registers, tombstones) = source
        .export_page_ranges_delta_filtered(&source_ranges, &requester_rows, 1)
        .await
        .unwrap();

    let mut register_keys: Vec<_> = registers.into_iter().map(|(row_key, _)| row_key).collect();
    let mut tombstone_keys: Vec<_> = tombstones.into_iter().map(|(row_key, _)| row_key).collect();
    register_keys.sort();
    tombstone_keys.sort();

    assert_eq!(register_keys, vec![key(2), key(4)]);
    assert_eq!(tombstone_keys, vec![key(5)]);
}

/// Row filtering must follow the requested semantic root schema rather than raw register data.
#[tokio::test]
async fn row_digests_follow_root_schema_projection() {
    let (_source_dir, source_db) = temp_db();
    let (_requester_dir, requester_db) = temp_db();
    let source: CrdtMstStore<VersionedAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(source_db, actor(1)).unwrap();
    let requester: CrdtMstStore<VersionedAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(requester_db, actor(2)).unwrap();
    let row_key = key(7);

    source
        .upsert(
            &row_key,
            VersionedValue {
                name: "shared".to_string(),
                alias: "remote".to_string(),
            },
        )
        .await
        .unwrap();
    requester
        .upsert(
            &row_key,
            VersionedValue {
                name: "shared".to_string(),
                alias: "local".to_string(),
            },
        )
        .await
        .unwrap();

    let ranges_v1 = source.page_range_summary_at_version(1).await.unwrap();
    let requester_v1 = requester
        .row_digests_for_ranges(&ranges_v1, 1)
        .await
        .unwrap();
    let (registers_v1, tombstones_v1) = source
        .export_page_ranges_delta_filtered(&ranges_v1, &requester_v1, 1)
        .await
        .unwrap();
    assert!(registers_v1.is_empty());
    assert!(tombstones_v1.is_empty());

    let ranges_v2 = source.page_range_summary_at_version(2).await.unwrap();
    let requester_v2 = requester
        .row_digests_for_ranges(&ranges_v2, 2)
        .await
        .unwrap();
    let (registers_v2, tombstones_v2) = source
        .export_page_ranges_delta_filtered(&ranges_v2, &requester_v2, 2)
        .await
        .unwrap();
    assert_eq!(registers_v2.len(), 1);
    assert!(tombstones_v2.is_empty());
}

/// Schema projection must change roots without discarding fields from durable registers.
#[tokio::test]
async fn root_schema_versions_change_snapshot_projection_without_losing_raw_registers() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<VersionedAdapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    let k = key(7);
    store
        .upsert(
            &k,
            VersionedValue {
                name: "alpha".to_string(),
                alias: "v2-visible".to_string(),
            },
        )
        .await
        .unwrap();

    let snapshot_v1 = store.get_snapshot(&k).unwrap().unwrap();
    assert_eq!(
        snapshot_v1.as_slice(),
        &[VersionedProjection {
            name: "alpha".to_string(),
            alias: None,
        }]
    );

    let root_v1 = store.root_digest_at_version(1).await.unwrap();
    assert_eq!(store.current_root_schema_version(), 1);
    assert_eq!(store.root_digest().await.unwrap(), root_v1);

    let root_v2 = store.root_digest_at_version(2).await.unwrap();
    assert_ne!(root_v1, root_v2);

    let ranges_v1 = store.page_range_summary_at_version(1).await.unwrap();
    let ranges_v2 = store.page_range_summary_at_version(2).await.unwrap();
    assert_ne!(ranges_v1, ranges_v2);

    assert_eq!(store.current_root_schema_version(), 1);
    assert_eq!(store.root_digest().await.unwrap(), root_v1);
    let snapshot_after_non_current_reads = store.get_snapshot(&k).unwrap().unwrap();
    assert_eq!(snapshot_after_non_current_reads, snapshot_v1);

    let raw_reg = store.get_reg(&k).unwrap().unwrap();
    assert_eq!(
        raw_reg.read_values(),
        vec![VersionedValue {
            name: "alpha".to_string(),
            alias: "v2-visible".to_string(),
        }]
    );

    store.rebuild_mst_from_disk_at_version(2).await.unwrap();
    assert_eq!(store.current_root_schema_version(), 2);
    assert_eq!(store.root_digest().await.unwrap(), root_v2);

    let snapshot_v2 = store.get_snapshot(&k).unwrap().unwrap();
    assert_eq!(
        snapshot_v2.as_slice(),
        &[VersionedProjection {
            name: "alpha".to_string(),
            alias: Some("v2-visible".to_string()),
        }]
    );
}
