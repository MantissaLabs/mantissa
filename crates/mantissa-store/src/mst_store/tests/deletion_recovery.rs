use super::*;

/// Deletes damaged rows through each supported path without requiring a readable tree first.
#[tokio::test]
async fn deletions_remove_rows_that_prevent_index_repair() {
    for operation in ["remove", "purge", "tombstone", "delta"] {
        let (_directory, database) = temp_db();
        let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(database.clone(), actor(1)).unwrap();
        store
            .upsert_many([
                (key(1), "damaged first".to_string()),
                (key(2), "damaged second".to_string()),
                (key(3), "retained".to_string()),
            ])
            .await
            .unwrap();

        let transaction = database.begin_write().unwrap();
        {
            let mut values = transaction.open_table(TestTables::values()).unwrap();
            for row_key in [key(1), key(2)] {
                values
                    .insert(row_key.as_ref(), b"invalid register".as_slice())
                    .unwrap();
            }
        }
        transaction.commit().unwrap();
        assert!(store.rebuild_mst_from_disk().await.is_err());

        for row_key in [key(1), key(2)] {
            let clock_before = store.change_clock();
            match operation {
                "remove" => {
                    store.remove(&row_key).await.unwrap();
                }
                "purge" => store.purge_local(&row_key).await.unwrap(),
                "tombstone" => store.apply_tombstone(&row_key, 1).await.unwrap(),
                "delta" => {
                    let tombstone = TombstoneRecord::new(1, actor(2).as_bytes().to_vec(), 1);
                    store
                        .apply_delta_chunk_update_mst(Vec::new(), vec![(row_key, tombstone)])
                        .await
                        .unwrap();
                }
                _ => unreachable!(),
            }

            assert!(!store.exists(&row_key).unwrap(), "{operation}");
            assert_eq!(store.has_tombstone(&row_key).unwrap(), operation != "purge");
            assert!(store.change_clock() > clock_before);

            if row_key == key(1) {
                // The second damaged row still blocks roots, but must not block its own removal.
                assert!(store.root_digest().await.is_err());
                assert!(store.page_range_summary().await.is_err());
            }
        }

        let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(database, actor(1)).unwrap();
        assert_eq!(
            store.root_digest().await.unwrap(),
            reopened.root_digest().await.unwrap(),
            "{operation}"
        );
        assert_eq!(
            store.get_snapshot(&key(3)).unwrap().unwrap().as_slice(),
            &["retained".to_string()]
        );
    }
}

/// Deleting from a reopened store must not mark an incomplete tree as current.
#[tokio::test]
async fn deletion_from_reopened_store_preserves_unrelated_rows() {
    for operation in ["remove", "purge", "tombstone", "delta"] {
        let (_directory, database) = temp_db();
        let original: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(database.clone(), actor(1)).unwrap();
        original
            .upsert_many([
                (key(1), "removed".to_string()),
                (key(2), "retained".to_string()),
            ])
            .await
            .unwrap();
        let reopened: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(database.clone(), actor(1)).unwrap();

        match operation {
            "remove" => {
                reopened.remove(&key(1)).await.unwrap();
            }
            "purge" => reopened.purge_local(&key(1)).await.unwrap(),
            "tombstone" => reopened.apply_tombstone(&key(1), 1).await.unwrap(),
            "delta" => {
                let tombstone = TombstoneRecord::new(1, actor(2).as_bytes().to_vec(), 1);
                reopened
                    .apply_delta_chunk_update_mst(Vec::new(), vec![(key(1), tombstone)])
                    .await
                    .unwrap();
            }
            _ => unreachable!(),
        }

        let complete: CrdtMstStore<Adapter, XXHash128, TestTables> =
            CrdtMstStore::open(database, actor(1)).unwrap();
        assert_eq!(
            reopened.root_digest().await.unwrap(),
            complete.root_digest().await.unwrap(),
            "{operation}"
        );
        assert_eq!(
            reopened.get_snapshot(&key(2)).unwrap().unwrap().as_slice(),
            &["retained".to_string()]
        );
    }
}

/// A delta must delete a damaged register while retaining unrelated rows and incoming values.
#[tokio::test]
async fn mixed_delta_removes_damaged_row_and_preserves_other_values() {
    let (_directory, database) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(database.clone(), actor(1)).unwrap();
    store
        .upsert_many([
            (key(1), "damaged".to_string()),
            (key(2), "retained".to_string()),
        ])
        .await
        .unwrap();
    let transaction = database.begin_write().unwrap();
    {
        let mut values = transaction.open_table(TestTables::values()).unwrap();
        values
            .insert(key(1).as_ref(), b"invalid register".as_slice())
            .unwrap();
    }
    transaction.commit().unwrap();
    assert!(store.rebuild_mst_from_disk().await.is_err());
    let incoming = concurrent_reg(&[(2, 1, "received")]);
    let tombstone = TombstoneRecord::new(1, actor(2).as_bytes().to_vec(), 1);

    store
        .apply_delta_chunk_update_mst(vec![(key(3), incoming)], vec![(key(1), tombstone)])
        .await
        .unwrap();

    let complete: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(database, actor(1)).unwrap();
    assert_eq!(
        store.root_digest().await.unwrap(),
        complete.root_digest().await.unwrap()
    );
    assert_eq!(
        store.get_snapshot(&key(2)).unwrap().unwrap().as_slice(),
        &["retained".to_string()]
    );
    assert_eq!(
        store.get_snapshot(&key(3)).unwrap().unwrap().as_slice(),
        &["received".to_string()]
    );
}
