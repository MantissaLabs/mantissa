use std::fs;
use std::io::SeekFrom;
use std::os::unix::fs::PermissionsExt;
use std::time::{Duration, SystemTime};

use mantissa_registry::{
    ContentStore, Digest, Error, Limits, ManifestReference, UPLOAD_LIFETIME_SECS,
};
use serde_json::json;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, duplex};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const REPOSITORY: &str = "examples/guest";
const OTHER_REPOSITORY: &str = "private/guest";
const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
const SIGNATURE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";

/// Opens isolated storage with the same directory layout as a daemon.
fn fixture(limits: Limits) -> (TempDir, ContentStore) {
    let directory = tempfile::tempdir().expect("temporary data root");
    let store =
        ContentStore::open(directory.path().join("registry"), limits).expect("open content store");

    (directory, store)
}

/// Starts and fills a session without publishing it, so tests can exercise finalization separately.
async fn staged(
    store: &ContentStore,
    repository: &str,
    bytes: &'static [u8],
) -> mantissa_registry::UploadId {
    let id = store.begin_upload(repository).expect("start upload");
    let offset = store
        .append_upload(repository, id, 0, bytes.len() as u64, bytes)
        .await
        .expect("append bytes");
    assert_eq!(
        offset,
        bytes.len() as u64,
        "complete part must advance offset"
    );

    id
}

/// Finishes a blob transfer so cleanup sees the same records an OCI upload creates.
async fn completed(store: &ContentStore, repository: &str, bytes: &'static [u8]) -> Digest {
    let id = staged(store, repository, bytes).await;
    let digest = Digest::of(bytes);
    store
        .finish_upload(repository, id, bytes.len() as u64, digest)
        .expect("finish blob upload");

    digest
}

/// Resolves the on-disk digest path to verify when bytes are actually reclaimed.
fn blob_file(directory: &TempDir, digest: Digest) -> std::path::PathBuf {
    let digest = digest.to_string();
    let filename = digest
        .strip_prefix("sha256:")
        .expect("SHA-256 blob filename");
    directory
        .path()
        .join("registry/blobs/sha256")
        .join(filename)
}

/// Expiry removes one repository's link without deleting a layer used in another repository.
#[tokio::test]
async fn completed_blob_cleanup_preserves_shared_manifest_content() -> TestResult {
    let (directory, store) = fixture(Limits::default());
    let bytes = b"layer stored in two repositories";
    let layer = completed(&store, REPOSITORY, bytes).await;
    completed(&store, OTHER_REPOSITORY, bytes).await;
    let config = completed(&store, OTHER_REPOSITORY, b"{}").await;
    let manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "config": {
            "mediaType": "application/vnd.oci.image.config.v1+json",
            "digest": config.to_string(),
            "size": 2,
        },
        "layers": [{
            "mediaType": "application/vnd.oci.image.layer.v1.tar",
            "digest": layer.to_string(),
            "size": bytes.len(),
        }],
    }))?;
    let release = Digest::of(&manifest);
    store.put_manifest(
        OTHER_REPOSITORY,
        ManifestReference::Digest(release),
        OCI_MANIFEST,
        &manifest,
    )?;

    let cutoff = SystemTime::now() + Duration::from_hours(25);
    store.expire_unreferenced_blobs(cutoff, 16)?;

    assert_eq!(
        store.blob_size(REPOSITORY, layer)?,
        None,
        "the unused repository link expires"
    );
    assert_eq!(
        store.repository_bytes(REPOSITORY)?,
        0,
        "cleanup returns the unused repository quota"
    );
    assert_eq!(
        fs::read(blob_file(&directory, layer))?,
        bytes,
        "the other repository still owns the file"
    );
    assert!(
        store.verify_blob(OTHER_REPOSITORY, config)?,
        "the manifest keeps its config"
    );
    assert!(
        store.verify_blob(OTHER_REPOSITORY, release)?,
        "publication by digest keeps the manifest"
    );

    Ok(())
}

/// A completed blob keeps its grace period and an open download delays cleanup.
#[tokio::test]
async fn completed_blob_cleanup_waits_for_grace_and_open_downloads() -> TestResult {
    let limits = Limits::default();
    let (directory, store) = fixture(limits);
    let digest = completed(&store, REPOSITORY, b"download that is still open").await;
    let stored_file = blob_file(&directory, digest);
    let reader = store
        .open_blob(REPOSITORY, digest)?
        .expect("open a download");
    let now = SystemTime::now();

    store.expire_unreferenced_blobs(now + Duration::from_hours(23), 16)?;
    assert!(
        stored_file.is_file(),
        "completed bytes have a full day of grace"
    );

    let cutoff = now + Duration::from_hours(25);
    store.expire_unreferenced_blobs(cutoff, 16)?;
    assert!(
        stored_file.is_file(),
        "an open download still needs the file"
    );
    drop(reader);
    drop(store);

    let store = ContentStore::open(directory.path().join("registry"), limits)?;
    store.expire_unreferenced_blobs(cutoff + Duration::from_mins(2), 16)?;

    assert_eq!(
        store.blob_size(REPOSITORY, digest)?,
        None,
        "expired membership is removed after the reader closes"
    );
    assert!(
        !stored_file.exists(),
        "cleanup returns disk space after the reader closes"
    );

    Ok(())
}

/// Each completed offset survives restart and only matching content can become visible.
#[tokio::test]
async fn registry_upload_resumes_and_rejects_wrong_digests() -> TestResult {
    let limits = Limits::default();
    let (directory, store) = fixture(limits);
    let id = staged(&store, REPOSITORY, b"signed ").await;
    drop(store);

    let root = directory.path().join("registry");
    let store = ContentStore::open(&root, limits).expect("reopen staged upload");
    assert_eq!(store.upload_offset(REPOSITORY, id)?, 7);
    assert!(matches!(
        store.upload_offset(OTHER_REPOSITORY, id),
        Err(Error::UploadUnknown)
    ));
    assert!(matches!(
        store
            .append_upload(REPOSITORY, id, 0, 5, &b"guest"[..])
            .await,
        Err(Error::Offset { expected: 7 })
    ));
    assert!(matches!(
        store
            .append_upload(REPOSITORY, id, 7, 6, &b"guest"[..])
            .await,
        Err(Error::SizeMismatch)
    ));
    assert_eq!(store.upload_offset(REPOSITORY, id)?, 7);

    let size = store
        .append_upload(REPOSITORY, id, 7, 5, &b"guest"[..])
        .await
        .expect("resumed part");
    let wrong = Digest::of(b"an unrelated digest");
    assert!(matches!(
        store.finish_upload(REPOSITORY, id, size, wrong),
        Err(Error::DigestMismatch)
    ));
    assert_eq!(store.blob_size(REPOSITORY, wrong)?, None);
    assert_eq!(store.upload_offset(REPOSITORY, id)?, size);

    let digest = Digest::of(b"signed guest");
    store
        .finish_upload(REPOSITORY, id, size, digest)
        .expect("publish verified upload");
    drop(store);

    let store = ContentStore::open(root, limits).expect("reopen published upload");
    assert!(matches!(
        store.upload_offset(REPOSITORY, id),
        Err(Error::UploadUnknown)
    ));
    let mut blob = store
        .open_blob(REPOSITORY, digest)?
        .expect("published bytes");
    let mut bytes = Vec::new();
    blob.seek(SeekFrom::Start(7)).await?;
    blob.read_to_end(&mut bytes).await?;

    assert_eq!(blob.size, 12);
    assert_eq!(bytes, b"guest");

    Ok(())
}

/// Frees abandoned upload space after restart while an active continuation keeps its claim.
#[tokio::test]
async fn registry_expires_abandoned_uploads_after_restart() -> TestResult {
    const BYTES: &[u8] = b"layer";
    let limits = Limits {
        repository_bytes: BYTES.len() as u64,
        ..Limits::default()
    };
    let (directory, store) = fixture(limits);
    let abandoned = staged(&store, REPOSITORY, BYTES).await;
    let active = store.begin_upload(OTHER_REPOSITORY)?;
    drop(store);

    let root = directory.path().join("registry");
    let store = ContentStore::open(&root, limits)?;
    let (mut writer, reader) = duplex(1);
    let worker = store.clone();
    let ongoing = tokio::spawn(async move {
        worker
            .append_upload(OTHER_REPOSITORY, active, 0, 4, reader)
            .await
    });
    tokio::time::timeout(Duration::from_secs(5), writer.write_all(b"ab")).await??;
    let before_expiry = SystemTime::now();
    let after_expiry = before_expiry + Duration::from_secs(UPLOAD_LIFETIME_SECS + 1);

    assert_eq!(
        store.expire_uploads(before_expiry, 8)?,
        0,
        "recent uploads stay available"
    );
    assert_eq!(
        store.expire_uploads(after_expiry, 8)?,
        1,
        "only the abandoned session can be claimed for expiry"
    );
    assert!(matches!(
        store.upload_offset(REPOSITORY, abandoned),
        Err(Error::UploadUnknown)
    ));
    assert_eq!(
        store.repository_bytes(REPOSITORY)?,
        0,
        "expiry releases the staging quota"
    );

    writer.write_all(b"cd").await?;
    writer.shutdown().await?;
    assert_eq!(
        ongoing.await??,
        4,
        "the in-progress request still advances its offset"
    );
    let digest = Digest::of(b"abcd");
    store.finish_upload(OTHER_REPOSITORY, active, 4, digest)?;

    assert_eq!(
        store.expire_uploads(after_expiry, 8)?,
        0,
        "finalized uploads leave the expiry index"
    );
    assert!(store.verify_blob(OTHER_REPOSITORY, digest)?);
    assert_eq!(
        fs::read_dir(root.join("staging"))?.count(),
        0,
        "expiry and finalization release both staging files"
    );

    Ok(())
}

/// Restores a damaged file after restart without changing the repository index.
#[tokio::test]
async fn registry_repairs_stored_bytes_without_changing_membership() -> TestResult {
    const LAYER: &[u8] = b"verified layer";
    const CORRUPT_LAYER: &[u8] = b"modified layer";

    let limits = Limits::default();
    let (directory, store) = fixture(limits);
    let id = staged(&store, REPOSITORY, LAYER).await;
    let size = LAYER.len() as u64;
    let digest = Digest::of(LAYER);
    store.finish_upload(REPOSITORY, id, size, digest)?;
    assert!(
        store.verify_blob(REPOSITORY, digest)?,
        "the published bytes match the repository digest"
    );

    let root = directory.path().join("registry");
    let path = fs::read_dir(root.join("blobs/sha256"))?
        .next()
        .expect("the published file has a directory entry")?
        .path();
    drop(store);
    fs::write(&path, CORRUPT_LAYER)?;

    let store = ContentStore::open(&root, limits)?;
    assert_eq!(
        store.blob_size(REPOSITORY, digest)?,
        Some(size),
        "the index still records the original digest and size"
    );
    assert_eq!(
        path.metadata()?.len(),
        size,
        "the corrupted bytes have the same size"
    );
    assert!(
        !store.verify_blob(REPOSITORY, digest)?,
        "verification detects corruption that a length check misses"
    );

    let wrong_digest = store.restore_blob(REPOSITORY, digest, CORRUPT_LAYER).await;
    let wrong_size = store.restore_blob(REPOSITORY, digest, &b"short"[..]).await;

    assert!(matches!(wrong_digest, Err(Error::DigestMismatch)));
    assert!(matches!(wrong_size, Err(Error::SizeMismatch)));
    assert_eq!(
        fs::read(&path)?,
        CORRUPT_LAYER,
        "rejected bytes must never reach the stored file"
    );

    fs::remove_file(&path)?;
    assert!(
        !store.verify_blob(REPOSITORY, digest)?,
        "verification detects a missing file even with repository membership"
    );

    store.restore_blob(REPOSITORY, digest, LAYER).await?;

    assert_eq!(
        store.blob_size(REPOSITORY, digest)?,
        Some(size),
        "repair keeps the existing repository membership"
    );
    assert_eq!(fs::read(path)?, LAYER, "repair restores the original bytes");
    assert!(store.verify_blob(REPOSITORY, digest)?);
    assert!(
        store.blob_size(OTHER_REPOSITORY, digest)?.is_none(),
        "repair creates no membership in another repository"
    );
    assert_eq!(
        fs::read_dir(root.join("staging"))?.count(),
        0,
        "both failed and successful repairs clean up their staging files"
    );

    Ok(())
}

/// Concurrent completions share a file while visibility and quota belong to each repository.
#[tokio::test]
async fn registry_deduplicates_concurrent_publications() -> TestResult {
    const LAYER: &[u8] = b"shared layer";
    let (directory, store) = fixture(Limits::default());
    let first = staged(&store, REPOSITORY, LAYER).await;
    let second = staged(&store, OTHER_REPOSITORY, LAYER).await;
    let size = LAYER.len() as u64;
    let digest = Digest::of(LAYER);

    assert_eq!(store.blob_size(OTHER_REPOSITORY, digest)?, None);

    let first_store = store.clone();
    let second_store = store.clone();
    let (first, second) = tokio::join!(
        tokio::task::spawn_blocking(move || {
            first_store.finish_upload(REPOSITORY, first, size, digest)
        }),
        tokio::task::spawn_blocking(move || {
            second_store.finish_upload(OTHER_REPOSITORY, second, size, digest)
        }),
    );
    first??;
    second??;

    let duplicate = staged(&store, REPOSITORY, LAYER).await;
    store.finish_upload(REPOSITORY, duplicate, size, digest)?;

    assert_eq!(store.blob_size(REPOSITORY, digest)?, Some(size));
    assert_eq!(store.blob_size(OTHER_REPOSITORY, digest)?, Some(size));
    assert_eq!(store.blob_size("another/repository", digest)?, None);

    let root = directory.path().join("registry");
    assert_eq!(fs::read_dir(root.join("blobs/sha256"))?.count(), 1);
    assert_eq!(fs::read_dir(root.join("staging"))?.count(), 0);
    assert_eq!(root.metadata()?.permissions().mode() & 0o777, 0o700);

    Ok(())
}

/// A request reserves its part before reading, and unrelated requests cannot spend that space.
#[tokio::test]
async fn registry_bounds_concurrent_parts_and_repository_quota() -> TestResult {
    let limits = Limits {
        repository_bytes: 5,
        concurrent_transfers: 2,
        ..Limits::default()
    };
    let (_directory, store) = fixture(limits);
    let first = store.begin_upload(REPOSITORY)?;
    let second = store.begin_upload(REPOSITORY)?;
    let (mut writer, reader) = duplex(1);

    let uploading = store.clone();
    let append = tokio::spawn(async move {
        uploading
            .append_upload(REPOSITORY, first, 0, 4, reader)
            .await
    });
    writer.write_all(b"ab").await?;

    assert!(matches!(
        store
            .append_upload(REPOSITORY, first, 0, 1, &b"e"[..])
            .await,
        Err(Error::UploadBusy)
    ));
    assert!(matches!(
        store
            .append_upload(REPOSITORY, second, 0, 2, &b"ef"[..])
            .await,
        Err(Error::RepositoryQuota)
    ));
    assert_eq!(store.upload_offset(REPOSITORY, second)?, 0);

    writer.write_all(b"cd").await?;
    writer.shutdown().await?;
    assert_eq!(append.await??, 4);

    store.cancel_upload(REPOSITORY, first)?;
    let offset = store
        .append_upload(REPOSITORY, second, 0, 5, &b"efghi"[..])
        .await?;
    assert_eq!(offset, 5);

    Ok(())
}

/// A dropped request releases its claim after restoring the last committed offset.
#[tokio::test]
async fn registry_resumes_after_the_append_request_is_cancelled() -> TestResult {
    let (_directory, store) = fixture(Limits::default());
    let id = staged(&store, REPOSITORY, b"prefix").await;
    let (mut writer, reader) = duplex(1);
    let uploading = store.clone();
    let append =
        tokio::spawn(async move { uploading.append_upload(REPOSITORY, id, 6, 4, reader).await });

    tokio::time::timeout(Duration::from_secs(5), writer.write_all(b"ab")).await??;
    append.abort();
    assert!(append.await.expect_err("cancelled request").is_cancelled());

    let offset = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match store
                .append_upload(REPOSITORY, id, 6, 4, &b"tail"[..])
                .await
            {
                Err(Error::UploadBusy) => tokio::task::yield_now().await,
                result => break result,
            }
        }
    })
    .await??;
    assert_eq!(offset, 10, "retry must append to the last committed offset");
    store.finish_upload(REPOSITORY, id, offset, Digest::of(b"prefixtail"))?;

    Ok(())
}

/// Pressure cannot create a staging entry, and an active reader holds its transfer slot.
#[tokio::test]
async fn registry_enforces_disk_headroom_and_transfer_limit() -> TestResult {
    let (directory, full) = fixture(Limits {
        disk_headroom_bytes: u64::MAX,
        ..Limits::default()
    });

    assert!(matches!(
        full.begin_upload(REPOSITORY),
        Err(Error::DiskHeadroom)
    ));
    assert_eq!(
        fs::read_dir(directory.path().join("registry/staging"))?.count(),
        0
    );

    let (_directory, store) = fixture(Limits {
        concurrent_transfers: 1,
        ..Limits::default()
    });
    let bytes = b"one file";
    let id = staged(&store, REPOSITORY, bytes).await;
    let digest = Digest::of(bytes);
    store.finish_upload(REPOSITORY, id, bytes.len() as u64, digest)?;

    let blob = store
        .open_blob(REPOSITORY, digest)?
        .expect("published blob");
    assert!(matches!(
        store.begin_upload(REPOSITORY),
        Err(Error::TransferLimit)
    ));

    drop(blob);
    assert!(store.begin_upload(REPOSITORY).is_ok());

    Ok(())
}

/// Exact index bytes, platform links, and signatures remain available by name after restart.
#[tokio::test]
async fn registry_indexes_early_referrers_without_rewriting_the_signed_index() -> TestResult {
    let limits = Limits::default();
    let (directory, store) = fixture(limits);
    let amd64 = Digest::of(b"amd64 architecture manifest");
    let arm64 = Digest::of(b"arm64 architecture manifest");
    let index = serde_json::to_vec_pretty(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_INDEX,
        "artifactType": "application/vnd.example.guest",
        "manifests": [
            {
                "mediaType": OCI_MANIFEST,
                "digest": amd64.to_string(),
                "size": 27,
                "platform": { "architecture": "amd64", "os": "linux" }
            },
            {
                "mediaType": OCI_MANIFEST,
                "digest": arm64.to_string(),
                "size": 27,
                "platform": { "architecture": "arm64", "os": "linux" }
            }
        ]
    }))?;
    let digest = Digest::of(&index);
    let signed = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": OCI_MANIFEST,
        "artifactType": SIGNATURE,
        "config": {
            "mediaType": "application/vnd.oci.empty.v1+json",
            "digest": Digest::of(b"{}").to_string(),
            "size": 2
        },
        "layers": [],
        "subject": {
            "mediaType": OCI_INDEX,
            "digest": digest.to_string(),
            "size": index.len()
        },
        "annotations": { "org.opencontainers.artifact.description": "guest signature" }
    }))?;
    let attached = Digest::of(&signed);

    store.put_manifest(
        REPOSITORY,
        ManifestReference::Digest(attached),
        OCI_MANIFEST,
        &signed,
    )?;
    assert!(
        store
            .open_manifest(REPOSITORY, ManifestReference::Digest(digest))?
            .is_none()
    );
    let early = store.referrers(REPOSITORY, digest, None, None, 1)?.entries;
    assert_eq!(early.len(), 1);
    assert_eq!(early[0].digest, attached);
    assert_eq!(early[0].artifact_type.as_deref(), Some(SIGNATURE));

    let tag = ManifestReference::Tag("1.4.3");
    assert!(matches!(
        store.put_manifest(
            REPOSITORY,
            ManifestReference::Digest(attached),
            OCI_INDEX,
            &index
        ),
        Err(Error::DigestMismatch)
    ));
    assert_eq!(
        store.put_manifest(REPOSITORY, tag, OCI_INDEX, &index)?,
        digest
    );
    drop(store);

    let store = ContentStore::open(directory.path().join("registry"), limits)?;
    let mut stored = store
        .open_manifest(REPOSITORY, tag)?
        .expect("indexed manifest");
    let mut actual = Vec::new();
    stored.body.read_to_end(&mut actual).await?;

    assert_eq!(actual, index);
    assert_eq!(stored.digest, digest);
    assert_eq!(
        stored.metadata.artifact_type.as_deref(),
        Some("application/vnd.example.guest")
    );
    assert_eq!(stored.metadata.manifests[0].digest, amd64.to_string());
    assert_eq!(stored.metadata.manifests[1].digest, arm64.to_string());
    assert_eq!(
        store.referrers(REPOSITORY, digest, None, None, 1)?.entries,
        early
    );
    assert!(
        store
            .referrers(REPOSITORY, digest, Some(attached), None, 1)?
            .entries
            .is_empty()
    );
    assert!(
        store
            .referrers(OTHER_REPOSITORY, digest, None, None, 1)?
            .entries
            .is_empty()
    );
    assert!(store.open_manifest(OTHER_REPOSITORY, tag)?.is_none());

    Ok(())
}
