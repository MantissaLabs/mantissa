use super::*;
use crate::images::ImageError;
use rand::{RngCore, SeedableRng, rngs::StdRng};
use tokio_util::sync::CancellationToken;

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
    let bytes = original.len() as u64;
    let digest = Digest::of(&original).to_string();
    let descriptor = write_layer(
        file,
        &mut encrypted,
        &key,
        bytes,
        &digest,
        3 * CHUNK_BYTES as u64,
    )?;

    assert_eq!(descriptor.size, encrypted.len() as u64);
    assert_eq!(descriptor.digest, Digest::of(&encrypted).to_string());

    let cancellation = CancellationToken::new();
    let mut restored = Vec::new();
    restore::restore_layer(
        &encrypted[..],
        &mut restored,
        &key,
        bytes,
        &digest,
        &cancellation,
    )?;
    assert!(
        restored == original,
        "decrypted layer changed the disk contents"
    );

    let verify = |input: &[u8], size, expected: &str| {
        restore::restore_layer(input, &mut io::sink(), &key, size, expected, &cancellation)
    };
    let full_record = CHUNK_BYTES + TAG_BYTES as usize;
    for (case, input) in [
        ("missing final record", &encrypted[..2 * full_record]),
        ("short final tag", &encrypted[..encrypted.len() - 1]),
    ] {
        assert!(
            matches!(
                verify(input, bytes, &digest),
                Err(ImageError::Verification(_))
            ),
            "{case}"
        );
    }

    assert!(
        matches!(
            verify(&encrypted, bytes - 1, &digest),
            Err(ImageError::Limit(_))
        ),
        "wrote beyond reservation"
    );
    assert!(
        verify(&encrypted, bytes + 1, &digest).is_err(),
        "accepted a short disk"
    );
    assert!(
        verify(&encrypted, bytes, &Digest::of(b"wrong disk").to_string()).is_err(),
        "accepted the wrong disk digest"
    );

    encrypted[0] ^= 1;
    assert!(
        verify(&encrypted, bytes, &digest).is_err(),
        "accepted a damaged record"
    );

    cancellation.cancel();
    assert_eq!(
        verify(&encrypted, bytes, &digest),
        Err(ImageError::Cancelled)
    );

    Ok(())
}

/// Only a complete, supported snapshot manifest can select disk restore.
/// In particular, a reserved repository name cannot authorize an arbitrary blob.
#[test]
fn snapshot_requires_the_versioned_manifest_and_one_disk() -> Result<()> {
    use crate::images::registry::Manifest;

    let source = SnapshotSource(Digest::of(b"setup"));
    let manifest: Manifest = serde_json::from_value(serde_json::json!({
        "schemaVersion": 2,
        "mediaType": "application/vnd.oci.image.manifest.v1+json",
        "artifactType": ARTIFACT,
        "annotations": {
            (SOURCE): source
        },
        "config": {
            "mediaType": CONFIG,
            "size": 6,
            "digest": Digest::of(b"config")
        },
        "layers": [{
            "mediaType": LAYER,
            "size": 4,
            "digest": Digest::of(b"disk")
        }]
    }))?;
    let (actual, _) = SnapshotSource::from_manifest(&manifest)?;
    assert_eq!(actual, source);

    let mut invalid = manifest.clone();
    invalid.artifact_type = Some("application/vnd.mantissa.snapshot.v2".into());
    assert!(
        SnapshotSource::from_manifest(&invalid).is_err(),
        "unknown version"
    );

    let mut invalid = manifest.clone();
    invalid.config.as_mut().unwrap().media_type = LAYER.into();
    assert!(
        SnapshotSource::from_manifest(&invalid).is_err(),
        "wrong config type"
    );

    let mut invalid = manifest.clone();
    invalid.layers[0].media_type = CONFIG.into();
    assert!(
        SnapshotSource::from_manifest(&invalid).is_err(),
        "wrong layer type"
    );

    let mut invalid = manifest.clone();
    invalid.layers.push(invalid.layers[0].clone());
    assert!(
        SnapshotSource::from_manifest(&invalid).is_err(),
        "extra layer"
    );

    let mut invalid = manifest;
    invalid.annotations.clear();
    assert!(
        SnapshotSource::from_manifest(&invalid).is_err(),
        "missing source"
    );

    Ok(())
}

/// Reject incompatible metadata at admission, before reserving disk space.
#[test]
fn snapshot_config_must_match_the_manifest_and_worker_limits() -> Result<()> {
    use crate::images::config::ImagesConfig;
    use crate::images::registry;
    use uuid::Uuid;

    let limits = ImagesConfig::default();
    let mut config = SnapshotConfig {
        owner: ImageOwner {
            workload_id: Uuid::new_v4(),
            task_epoch: 1,
            launch_attempt: 1,
        },
        architecture: "aarch64".into(),
        preparation_format: PREPARATION_FORMAT,
        image_digest: Digest::of(b"original image"),
        process: ImageProcess {
            working_directory: "/work".into(),
            stop_signal: libc::SIGTERM,
            ..Default::default()
        },
        filesystem_uuid: Uuid::new_v4(),
        disk_bytes: 32 << 20,
        disk_digest: Digest::of(b"filesystem").to_string(),
        layer: Descriptor {
            media_type: LAYER.into(),
            digest: Digest::of(b"encrypted").to_string(),
            size: 1024,
        },
        key: Zeroizing::new([1; 32]),
    };
    let layer: registry::Descriptor = serde_json::from_value(serde_json::to_value(&config.layer)?)?;
    config.validate(&layer, &limits)?;

    let smaller_worker = ImagesConfig {
        max_expanded_bytes: config.disk_bytes - 1,
        ..limits.clone()
    };
    assert!(matches!(
        config.validate(&layer, &smaller_worker),
        Err(ImageError::Limit(_))
    ));

    let replaced = registry::Descriptor {
        digest: Digest::of(b"different disk").to_string(),
        ..layer.clone()
    };
    assert!(
        config.validate(&replaced, &limits).is_err(),
        "replaced layer"
    );

    config.architecture = "unknown".into();
    assert!(
        config.validate(&layer, &limits).is_err(),
        "unsupported architecture"
    );
    config.architecture = "x86_64".into();

    config.process.working_directory = "relative".into();
    assert!(
        config.validate(&layer, &limits).is_err(),
        "relative working directory"
    );

    Ok(())
}
