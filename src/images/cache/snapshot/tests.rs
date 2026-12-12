use super::*;
use chacha20poly1305::aead::stream::DecryptorBE32;
use rand::{RngCore, SeedableRng, rngs::StdRng};

/// A delayed publication can arrive after the workload ID is used again.
/// Only the same session and exact launch may recover its original tag.
#[test]
fn snapshot_retry_requires_the_same_session_and_launch() {
    use uuid::Uuid;

    let session = Uuid::new_v4();
    let owner = ImageOwner {
        workload_id: Uuid::new_v4(),
        task_epoch: 3,
        launch_attempt: 2,
    };
    let source = SnapshotSource::for_session(session, owner);
    assert_eq!(SnapshotSource::for_session(session, owner), source);
    assert_ne!(
        SnapshotSource::for_session(Uuid::new_v4(), owner),
        source,
        "another session reused the source"
    );

    let new_workload = ImageOwner {
        workload_id: Uuid::new_v4(),
        ..owner
    };
    let new_epoch = ImageOwner {
        task_epoch: owner.task_epoch + 1,
        ..owner
    };
    let retry = ImageOwner {
        launch_attempt: owner.launch_attempt + 1,
        ..owner
    };
    for (change, other) in [
        ("workload ID", new_workload),
        ("task epoch", new_epoch),
        ("launch attempt", retry),
    ] {
        assert_ne!(
            SnapshotSource::for_session(session, other),
            source,
            "changing the {change} must change the snapshot source"
        );
    }
}

/// Use incompressible data to exercise multiple authenticated records and the final tag.
#[test]
fn snapshot_layer_round_trips_the_verified_disk() -> Result<()> {
    let mut original = vec![0u8; 2 * CHUNK_BYTES + 32];
    StdRng::seed_from_u64(42).fill_bytes(&mut original);
    let mut file = tempfile::tempfile()?;
    file.write_all(&original)?;
    file.rewind()?;

    let mut encrypted = Vec::new();
    let key = [7u8; 32];
    let descriptor = write_layer(
        file,
        &mut encrypted,
        &key,
        original.len() as u64,
        &Digest::of(&original).to_string(),
        3 * CHUNK_BYTES as u64,
    )?;
    assert_eq!(descriptor.size, encrypted.len() as u64);
    assert_eq!(descriptor.digest, Digest::of(&encrypted).to_string());

    const RECORD_BYTES: usize = CHUNK_BYTES + TAG_BYTES as usize;
    let (records, last) = encrypted.as_chunks::<RECORD_BYTES>();
    assert_eq!(records.len(), 2);

    let mut stream = DecryptorBE32::<ChaCha20Poly1305>::new((&key).into(), &Default::default());
    let mut compressed = Vec::new();
    for record in records {
        compressed.extend(
            stream
                .decrypt_next(record.as_slice())
                .expect("authenticate disk record"),
        );
    }

    compressed.extend(stream.decrypt_last(last).expect("authenticate end of disk"));

    let restored = zstd::stream::decode_all(compressed.as_slice())?;
    assert!(
        restored == original,
        "decrypted layer changed the disk contents"
    );

    Ok(())
}
