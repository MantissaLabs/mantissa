use super::*;
use crate::Limits;

type TestResult = std::result::Result<(), Box<dyn std::error::Error>>;

const REPOSITORY: &str = "tests/guest";
const CONTENT: &[u8] = b"verified registry bytes";

/// Keeps a completed blob while a saved manifest intent still needs to publish its reference.
#[tokio::test]
async fn completed_blob_cleanup_waits_for_manifest_recovery() -> TestResult {
    let directory = tempfile::tempdir()?;
    let limits = Limits::default();
    let store = ContentStore::open(directory.path(), limits)?;
    let digest = Digest::of(CONTENT);
    let size = CONTENT.len() as u64;
    let upload = store.begin_upload(REPOSITORY)?;
    store
        .append_upload(REPOSITORY, upload, 0, size, CONTENT)
        .await?;
    store.finish_upload(REPOSITORY, upload, size, digest)?;

    let media_type = "application/vnd.oci.image.index.v1+json";
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": media_type,
        "manifests": [],
        "subject": {
            "mediaType": media_type,
            "digest": digest.to_string(),
            "size": size,
        },
    }))?;
    let referrer = Digest::of(&manifest);
    let pending = Upload {
        repository: REPOSITORY.to_owned(),
        offset: manifest.len() as u64,
        last_activity: crate::grants::now(),
        pending: Some(Publication {
            digest: referrer.0,
            manifest: Some(ManifestPublication {
                media_type: media_type.to_owned(),
                tag: None,
            }),
        }),
    };
    store.create_upload_record(&pending, &manifest)?;

    let cutoff = SystemTime::now() + std::time::Duration::from_hours(25);
    store.expire_unreferenced_blobs(cutoff, 16)?;
    assert!(
        store.verify_blob(REPOSITORY, digest)?,
        "cleanup must wait for the pending manifest"
    );
    drop(store);

    let store = ContentStore::open(directory.path(), limits)?;
    store.expire_unreferenced_blobs(cutoff + std::time::Duration::from_mins(2), 16)?;

    assert!(
        store.verify_blob(REPOSITORY, digest)?,
        "the recovered manifest keeps its subject"
    );
    assert!(
        store
            .manifest_info(REPOSITORY, ManifestReference::Digest(referrer))?
            .is_some(),
        "recovery completes the publication"
    );

    Ok(())
}

/// A saved part replaces the previous deadline so old index entries cannot delay cleanup.
#[tokio::test]
async fn a_saved_part_refreshes_the_upload_expiry() -> TestResult {
    let directory = tempfile::tempdir()?;
    let store = ContentStore::open(directory.path(), Limits::default())?;
    let upload = Upload {
        repository: REPOSITORY.to_owned(),
        offset: 0,
        last_activity: crate::grants::now() - 3600,
        pending: None,
    };
    let previous_expiry = upload.expiry().expect("unverified upload deadline");
    let id = store.create_upload_record(&upload, &[])?;

    store
        .append_upload(REPOSITORY, id, 0, CONTENT.len() as u64, CONTENT)
        .await?;

    let renewed = store.upload(REPOSITORY, id)?;
    let renewed_expiry = renewed.expiry().expect("renewed upload deadline");
    assert!(
        renewed_expiry > previous_expiry,
        "the saved part extends the deadline"
    );
    let read = store.0.database.begin_read()?;
    let index = read.open_table(UPLOADS_BY_EXPIRY)?;
    assert!(
        index.get((previous_expiry, id.as_bytes()))?.is_none(),
        "the old deadline is removed from the index"
    );
    assert!(
        index.get((renewed_expiry, id.as_bytes()))?.is_some(),
        "the renewed deadline is indexed"
    );

    Ok(())
}

/// A crash before a session insert or an offset update leaves no extra acknowledged bytes.
#[tokio::test]
async fn recovery_removes_unacknowledged_staging_bytes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("registry");
    let limits = Limits::default();
    let store = ContentStore::open(&root, limits)?;
    let id = store.begin_upload(REPOSITORY)?;
    store
        .append_upload(REPOSITORY, id, 0, 4, &b"part"[..])
        .await?;
    let staged = store.staging_path(id);
    let orphan = store.staging_path(UploadId::new_v4());

    // The file write completed before the process could commit the session or its new offset.
    let mut file = OpenOptions::new().append(true).open(&staged)?;
    file.write_all(b" uncommitted")?;
    file.sync_all()?;
    drop(file);
    fs::write(&orphan, b"session never committed")?;
    drop(store);

    let store = ContentStore::open(&root, limits)?;

    assert!(
        !orphan.exists(),
        "a staging name must have a durable upload row"
    );
    assert_eq!(fs::read(staged)?, b"part");
    assert_eq!(store.upload_offset(REPOSITORY, id)?, 4);

    Ok(())
}

/// Either filesystem state can follow a crash between the intent and membership commits.
#[test]
fn recovery_completes_verified_publications_on_both_sides_of_the_rename() -> TestResult {
    for (boundary, moved, synced) in [
        ("before rename", false, false),
        ("after rename", true, false),
        ("after directory sync", true, true),
    ] {
        let directory = tempfile::tempdir()?;
        let root = directory.path().join("registry");
        let limits = Limits::default();
        let store = ContentStore::open(&root, limits)?;
        let digest = Digest::of(CONTENT);
        let size = CONTENT.len() as u64;
        let id = store.create_upload_record(
            &Upload {
                repository: REPOSITORY.to_owned(),
                offset: size,
                last_activity: crate::grants::now(),
                pending: Some(Publication {
                    digest: digest.0,
                    manifest: None,
                }),
            },
            CONTENT,
        )?;
        if moved {
            fs::rename(store.staging_path(id), store.blob_path(digest))?;
        }
        if synced {
            sync_directory(&store.0.blobs)?;
            sync_directory(&store.0.staging)?;
        }
        assert_eq!(store.blob_size(REPOSITORY, digest)?, None, "{boundary}");
        drop(store);

        let store = ContentStore::open(&root, limits)?;

        assert_eq!(
            store.blob_size(REPOSITORY, digest)?,
            Some(size),
            "{boundary}"
        );
        assert_eq!(fs::read(store.blob_path(digest))?, CONTENT, "{boundary}");
        assert!(
            matches!(
                store.upload_offset(REPOSITORY, id),
                Err(Error::UploadUnknown)
            ),
            "{boundary}"
        );
        assert!(!store.staging_path(id).exists(), "{boundary}");
    }

    Ok(())
}

/// Recovery rebuilds the manifest name and subject link from a file moved before the index commit.
#[test]
fn recovery_commits_pending_manifest_indexes() -> TestResult {
    let directory = tempfile::tempdir()?;
    let root = directory.path().join("registry");
    let limits = Limits::default();
    let store = ContentStore::open(&root, limits)?;
    let media_type = "application/vnd.oci.image.index.v1+json";
    let subject = Digest::of(b"guest image");
    let bytes = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": media_type,
        "manifests": [],
        "subject": {
            "mediaType": media_type,
            "digest": subject.to_string(),
            "size": 11
        }
    }))?;
    let digest = Digest::of(&bytes);
    let id = store.create_upload_record(
        &Upload {
            repository: REPOSITORY.to_owned(),
            offset: bytes.len() as u64,
            last_activity: crate::grants::now(),
            pending: Some(Publication {
                digest: digest.0,
                manifest: Some(ManifestPublication {
                    media_type: media_type.into(),
                    tag: Some("signed".into()),
                }),
            }),
        },
        &bytes,
    )?;
    fs::rename(store.staging_path(id), store.blob_path(digest))?;
    drop(store);

    let store = ContentStore::open(&root, limits)?;
    let manifest = store
        .open_manifest(REPOSITORY, ManifestReference::Tag("signed"))?
        .expect("recovered manifest tag");
    let referrers = store.referrers(REPOSITORY, subject, None, None, 1)?.entries;

    assert_eq!(manifest.digest, digest);
    assert_eq!(referrers[0].digest, digest);

    Ok(())
}

/// A kernel ENOSPC error remains distinguishable from an invalid part or digest.
#[cfg(target_os = "linux")]
#[test]
fn write_part_reports_disk_full() -> TestResult {
    let mut file = File::options().write(true).open("/dev/full")?;

    let error = write_part(
        &mut file,
        Some(1),
        |buffer| {
            buffer[0] = 1;
            Ok(1)
        },
        |_| Ok(()),
    )
    .expect_err("a full filesystem cannot accept another byte");

    assert!(matches!(error, Error::Io(error) if error.kind() == io::ErrorKind::StorageFull));

    Ok(())
}
