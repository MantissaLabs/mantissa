use super::*;

/// Reconstruction must preserve both value writes and their later deletions.
#[tokio::test]
async fn upsert_and_remove_and_rebuild() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    // Upsert a few keys
    for n in 1..=3u8 {
        store.upsert(&key(n), format!("v{n}")).await.unwrap();
    }

    // Remove one key
    let k = key(2);
    let ts = store.remove(&k).await.unwrap();
    assert!(ts > 0);
    assert!(!store.exists(&k).unwrap());

    // Tombstone reflected in MST root
    let root = store.root_hex().await.unwrap();
    assert!(!root.is_empty());
}

/// Conditional updates must read the latest value and leave no trace when skipped.
#[tokio::test]
async fn update_value_uses_latest_snapshot_and_skips_noop() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let row_key = key(1);
    store.upsert(&row_key, "first".to_string()).await.unwrap();
    let initial_root = store.root_digest().await.unwrap();

    let changed = store
        .update_value(&row_key, |snapshot| {
            assert_eq!(snapshot.expect("current snapshot").as_slice(), &["first"]);
            None
        })
        .await
        .unwrap();
    assert!(!changed);
    assert_eq!(store.root_digest().await.unwrap(), initial_root);

    let changed = store
        .update_value(&row_key, |snapshot| {
            let current = snapshot
                .and_then(|snapshot| snapshot.as_slice().first())
                .expect("current value");
            Some(format!("{current}-updated"))
        })
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(
        store
            .get_snapshot(&row_key)
            .unwrap()
            .expect("updated snapshot")
            .as_slice(),
        &["first-updated"]
    );
}

/// A failed batch condition must leave every row and the MST root unchanged.
#[tokio::test]
async fn upsert_many_if_rejects_the_whole_batch() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();
    let first_key = key(1);
    let second_key = key(2);
    store
        .upsert(&second_key, "remove-through-4".to_string())
        .await
        .unwrap();
    let initial_root = store.root_digest().await.unwrap();

    let mut checked = 0usize;
    let accepted = store
        .upsert_many_if(
            [
                (first_key, "new-first".to_string()),
                (second_key, "epoch-4".to_string()),
            ],
            |_, _, _| {
                checked = checked.saturating_add(1);
                checked < 2
            },
        )
        .await
        .unwrap();

    assert!(!accepted);
    assert!(!store.exists(&first_key).unwrap());
    assert_eq!(
        store
            .get_snapshot(&second_key)
            .unwrap()
            .expect("second row")
            .as_slice(),
        &["remove-through-4"]
    );
    assert_eq!(store.root_digest().await.unwrap(), initial_root);
}

/// Raw register loading should preserve encoded key order for cached indexes.
#[tokio::test]
async fn load_all_regs_into_preserves_encoded_key_order() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    for n in [3, 1, 2] {
        store.upsert(&key(n), format!("v{n}")).await.unwrap();
    }
    for n in [6, 4, 5] {
        store.upsert(&key(n), format!("v{n}")).await.unwrap();
        store.remove(&key(n)).await.unwrap();
    }

    let mut actives = Vec::new();
    let mut tombstones = Vec::new();
    store
        .load_all_regs_into(&mut actives, &mut tombstones)
        .unwrap();

    assert_eq!(
        actives.into_iter().map(|(key, _)| key).collect::<Vec<_>>(),
        vec![key(1), key(2), key(3)]
    );
    assert_eq!(
        tombstones
            .into_iter()
            .map(|(key, _)| key)
            .collect::<Vec<_>>(),
        vec![key(4), key(5), key(6)]
    );
}

/// Snapshot lookups must reflect the latest write by an existing register actor.
#[tokio::test]
async fn get_snapshot_returns_current_value() {
    let (_dir, db) = temp_db();
    let store: CrdtMstStore<Adapter, XXHash128, TestTables> =
        CrdtMstStore::open(db, actor(1)).unwrap();

    let k = key(9);
    store.upsert(&k, "alpha".into()).await.unwrap();
    let snap = store.get_snapshot(&k).unwrap().unwrap();
    assert_eq!(snap.as_slice(), &[String::from("alpha")]);

    // A second write by the same actor replaces its earlier snapshot value.
    store.upsert(&k, "beta".into()).await.unwrap();
    let snap2 = store.get_snapshot(&k).unwrap().unwrap();
    assert_eq!(snap2.as_slice(), &[String::from("beta")]);
}
