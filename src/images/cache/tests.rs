use super::*;
use crate::images::config::RegistryConfig;
use crate::images::fixtures::{Artifact, Registry, filesystem_layers, simple_layer};
use crate::images::{ImageOwner, SessionDisk};
use mantissa_volume::{VolumeGeneration, VolumeId, catalog::ReplicaKey};
use serde_json::json;
use std::sync::atomic::Ordering as AtomicOrdering;
use std::time::Duration;
use tokio::sync::Notify;

/// Privileged disk tests run only when explicitly requested and never silently lose confinement.
fn enabled() -> bool {
    if std::env::var_os("MANTISSA_RUN_IMAGE_TESTS").is_none() {
        return false;
    }

    assert_eq!(
        unsafe { libc::geteuid() },
        0,
        "image disk tests require root"
    );

    true
}

/// Allocates independent cache, state, and database paths for one node's preparation lifecycle.
fn fixture(
    registry: &Registry,
) -> (
    tempfile::TempDir,
    ImagesConfig,
    MicrovmRuntimeConfig,
    Arc<Database>,
) {
    let directory = tempfile::tempdir_in("/var/tmp").unwrap();
    let runtime = MicrovmRuntimeConfig {
        cache_root: directory.path().join("cache"),
        state_root: directory.path().join("runtime"),
        storage_limit_bytes: 768 << 20,
        preparation_cpu_millis: 1000,
        preparation_memory_bytes: 256 << 20,
        ..Default::default()
    };
    let mut config = ImagesConfig {
        disk_headroom_bytes: 32 << 20,
        max_disk_bytes: 128 << 20,
        ..Default::default()
    };
    config.registries.insert(
        registry.host.clone(),
        RegistryConfig {
            allow_http: true,
            ..Default::default()
        },
    );
    let database = Arc::new(Database::create(directory.path().join("state.redb")).unwrap());

    (directory, config, runtime, database)
}

/// Gives each preparation a fresh registry client without sharing credential caches across callers.
async fn session(registry: &Registry, config: &ImagesConfig) -> RegistrySession {
    RegistrySession::open(
        &registry.image(),
        None,
        Arc::new(config.clone()),
        Arc::new(Semaphore::new(4)),
        crate::images::registry::RegistryUse::Pull,
    )
    .await
    .unwrap()
}

/// Waits for the kernel lock to close, including field destruction on another worker thread.
async fn wait_for_cache_release(cache: Arc<DiskCache>) {
    use std::os::fd::AsRawFd;

    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(cache.root.join("cache.lock"))
        .unwrap();
    drop(cache);

    tokio::time::timeout(Duration::from_secs(10), async {
        while unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

/// Change the contents without changing the length so only a digest check can detect the damage.
fn damage_disk(path: &Path) {
    use std::io::Write;

    let mut file = std::fs::OpenOptions::new().write(true).open(path).unwrap();
    file.write_all(b"changed").unwrap();
    file.sync_all().unwrap();
}

/// Recover a cached base offline and keep each VM's private disk across restarts.
#[tokio::test]
async fn image_cache_prepares_private_disks_and_recovers_owners() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        filesystem_layers(b"fixture"),
        json!({
            "Entrypoint": ["/payload"],
            "Cmd": ["default"],
            "User": "app",
            "WorkingDir": "/work",
        }),
        true,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database.clone())
        .await
        .unwrap();

    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();

    assert_eq!(base.manifest_digest, artifact.digest);
    assert_eq!((base.process.uid, base.process.gid), (1234, 5678));
    assert_eq!(base.process.supplementary_gids, [42]);

    drop((base, registry));
    wait_for_cache_release(cache).await;

    let cache = DiskCache::open(config.clone(), &runtime, database.clone())
        .await
        .unwrap();
    let base = cache
        .cached(&artifact.digest, std::env::consts::ARCH)
        .await
        .expect("verify the idle disk")
        .expect("reuse the cached disk without the registry");

    let owner = ImageOwner {
        workload_id: Uuid::new_v4(),
        task_epoch: 1,
        launch_attempt: 1,
    };
    let first = cache
        .private_copy(owner, &base, None, &CancellationToken::new())
        .await
        .unwrap();
    let repeated = cache
        .private_copy(owner, &base, None, &CancellationToken::new())
        .await
        .unwrap();
    let second = cache
        .private_copy(
            ImageOwner {
                workload_id: Uuid::new_v4(),
                ..owner
            },
            &base,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();

    assert_eq!(first.lease_id, repeated.lease_id);
    assert_ne!(first.disk_path, second.disk_path);

    {
        use std::os::unix::fs::MetadataExt;

        assert_ne!(
            std::fs::metadata(&first.disk_path).unwrap().ino(),
            std::fs::metadata(&second.disk_path).unwrap().ino()
        );
        assert_ne!(
            std::fs::metadata(&first.disk_path).unwrap().ino(),
            std::fs::metadata(&base.disk_path).unwrap().ino()
        );
        assert_eq!(
            std::fs::metadata(&base.disk_path).unwrap().mode() & 0o222,
            0
        );
    }

    let id = first.lease_id.unwrap();
    let private_path = first.disk_path.clone();
    let base_digest = file_digest(&base.disk_path, base.allocated_bytes)
        .await
        .unwrap();

    {
        use tokio::io::AsyncWriteExt;

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&first.disk_path)
            .await
            .unwrap();
        file.write_all(b"private-only").await.unwrap();
        file.flush().await.unwrap();
    }

    assert_eq!(
        file_digest(&base.disk_path, base.allocated_bytes)
            .await
            .unwrap(),
        base_digest
    );

    drop((base, first, repeated, second));
    wait_for_cache_release(cache).await;

    let cache = DiskCache::open(config.clone(), &runtime, database.clone())
        .await
        .unwrap();
    let base = cache
        .cached(&artifact.digest, std::env::consts::ARCH)
        .await
        .expect("look up the recovered base")
        .expect("the running VMs still own their base");

    {
        let leases = cache.leases.lock();
        let (_, private_image) = leases.get(&id).expect("persisted private disk lease");

        assert_eq!(leases.len(), 2);
        assert!(private_image.is_private());
    }

    assert!(base.is_shared());
    assert_eq!(
        tokio::fs::read(&private_path).await.unwrap()[..b"private-only".len()],
        *b"private-only"
    );

    cache.release(id).await.unwrap();

    assert!(!private_path.exists());

    // The second VM still owns the base. Recovery must detect damage before
    // accepting work and leave the disk in place for the owner.
    let disk = base.disk_path.clone();
    drop(base);
    wait_for_cache_release(cache).await;
    damage_disk(&disk);

    let recovery = DiskCache::open(config, &runtime, database).await;

    assert!(matches!(recovery, Err(ImageError::Verification(_))));
    assert!(disk.exists(), "discarded a base still owned by a VM");
}

/// One dropped waiter cannot cancel another caller, while the final waiter cancels and reaps work.
#[tokio::test]
async fn image_cache_shares_preparation_and_cancels_only_the_last_waiter() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, mut config, runtime, database) = fixture(&registry);
    config.max_waiters = 2;
    config.max_transfers = 2;
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();
    let pause = Arc::new(Notify::new());
    *registry.state.pause_blobs.lock() = Some(pause.clone());
    let first_cache = cache.clone();
    let manifest = artifact.digest.clone();
    let client = session(&registry, &config).await;
    let first = tokio::spawn(async move {
        first_cache
            .prepare(manifest, std::env::consts::ARCH.into(), client, None)
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), registry.state.requested.notified())
        .await
        .unwrap();

    let second_cache = cache.clone();
    let manifest = artifact.digest.clone();
    let client = session(&registry, &config).await;
    let second = tokio::spawn(async move {
        second_cache
            .prepare(manifest, std::env::consts::ARCH.into(), client, None)
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if cache
                .jobs
                .lock()
                .values()
                .any(|job| job.waiters.load(Ordering::Acquire) == 2)
            {
                break;
            }

            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert!(matches!(
        cache
            .prepare(
                artifact.digest.clone(),
                std::env::consts::ARCH.into(),
                session(&registry, &config).await,
                None
            )
            .await,
        Err(ImageError::Capacity(_))
    ));

    first.abort();
    let _ = first.await;

    assert!(
        !cache
            .jobs
            .lock()
            .values()
            .next()
            .unwrap()
            .cancellation
            .is_cancelled()
    );

    *registry.state.pause_blobs.lock() = None;
    pause.notify_waiters();
    let image = second.await.unwrap().unwrap();

    assert_eq!(image.manifest_digest, artifact.digest);
    assert_eq!(cache.entries.lock().len(), 1);

    let next = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("next", b"next")])],
        json!({}),
        false,
    );
    registry.publish(&next);
    *registry.state.pause_blobs.lock() = Some(pause.clone());
    let active_cache = cache.clone();
    let manifest = next.digest.clone();
    let client = session(&registry, &config).await;
    let active = tokio::spawn(async move {
        active_cache
            .prepare(manifest, std::env::consts::ARCH.into(), client, None)
            .await
    });
    tokio::time::timeout(Duration::from_secs(10), registry.state.requested.notified())
        .await
        .unwrap();
    active.abort();
    let _ = active.await;

    tokio::time::timeout(Duration::from_secs(10), async {
        while !cache.jobs.lock().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert!(
        tokio::fs::read_dir(runtime.cache_root.join("staging"))
            .await
            .unwrap()
            .next_entry()
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(cache.budget.reserved_bytes(), image.allocated_bytes);
    assert!(registry.state.blob_requests.load(AtomicOrdering::Relaxed) >= 2);
}

/// Durable owners block eviction and interrupted staging never appears as a completed disk.
#[tokio::test]
async fn image_cache_enforces_capacity_and_removes_interrupted_staging() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, config, mut runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database.clone())
        .await
        .unwrap();
    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();
    let private = cache
        .private_copy(
            ImageOwner {
                workload_id: Uuid::new_v4(),
                task_epoch: 1,
                launch_attempt: 1,
            },
            &base,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap();
    let id = private.lease_id.unwrap();
    runtime.storage_limit_bytes = base.allocated_bytes;
    let abandoned = Uuid::new_v4();
    cache
        .store
        .put(&LeaseRecord {
            id: abandoned,
            owner: ImageOwner {
                workload_id: Uuid::new_v4(),
                task_epoch: 1,
                launch_attempt: 1,
            },
            cache_key: "00".repeat(32),
            disk_bytes: 1 << 20,
            session: None,
            state: LeaseState::Preparing,
        })
        .unwrap();
    let abandoned_path = cache.instances.join(abandoned.to_string());
    tokio::fs::create_dir(&abandoned_path).await.unwrap();
    tokio::fs::write(abandoned_path.join("partial"), b"unfinished")
        .await
        .unwrap();
    drop((base, private));
    wait_for_cache_release(cache).await;
    let incomplete = runtime
        .cache_root
        .join("staging")
        .join(Uuid::new_v4().to_string());
    tokio::fs::create_dir(&incomplete).await.unwrap();
    tokio::fs::write(incomplete.join("partial"), b"unfinished")
        .await
        .unwrap();

    let cache = DiskCache::open(config, &runtime, database).await.unwrap();

    assert!(!incomplete.exists());
    assert!(!abandoned_path.exists());
    assert_eq!(cache.store.list().unwrap().len(), 1);
    assert!(matches!(
        cache.reserve(1).await,
        Err(ImageError::Capacity(_))
    ));
    cache.release(id).await.unwrap();
    let reservation = cache.reserve(runtime.storage_limit_bytes).await.unwrap();

    assert!(cache.entries.lock().is_empty());

    drop(reservation);

    assert_eq!(cache.budget.reserved_bytes(), 0);
}

/// Checks prepared ext4 contents inside Firecracker and compares image process defaults with Docker.
#[cfg(all(target_os = "linux", feature = "firecracker-tests"))]
#[tokio::test(flavor = "current_thread")]
async fn image_cache_boots_verified_filesystem_and_matches_docker_process_defaults()
-> anyhow::Result<()> {
    if !enabled() || std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let payload_directory = tempfile::tempdir()?;
            let payload = payload_directory.path().join("payload");
            let status = std::process::Command::new("rustc")
                .args([
                    "--edition=2024",
                    "-C",
                    "target-feature=+crt-static",
                    "-C",
                    "link-arg=-s",
                    "-O",
                ])
                .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/image.rs"))
                .arg("-o")
                .arg(&payload)
                .status()?;
            anyhow::ensure!(status.success(), "compile prepared-image guest fixture");

            let artifact = Artifact::new(
                if std::env::consts::ARCH == "aarch64" {
                    "arm64"
                } else {
                    "amd64"
                },
                filesystem_layers(&std::fs::read(&payload)?),
                json!({
                    "Entrypoint": ["/payload"],
                    "Cmd": ["process-default"],
                    "Env": ["FIRST=image", "SECOND=retained"],
                    "User": "app",
                    "WorkingDir": "/work",
                    "StopSignal": "SIGINT",
                }),
                true,
            );
            let registry = Registry::start(&artifact).await;
            let (_directory, config, runtime, database) = fixture(&registry);
            let cache = DiskCache::open(config.clone(), &runtime, database).await?;

            let base = cache
                .prepare(
                    artifact.digest.clone(),
                    std::env::consts::ARCH.into(),
                    session(&registry, &config).await,
                    None,
                )
                .await?;

            assert_eq!(base.process.stop_signal, libc::SIGINT);

            let tap = if std::env::var_os("MANTISSA_RUN_GUEST_NETWORK_TESTS").is_some() {
                Some(crate::images::guest_fixture::Tap::create()?)
            } else {
                None
            };

            for command in [
                vec!["filesystem".into()],
                vec![],
                vec!["process-override".into()],
            ] {
                let private = cache
                    .private_copy(
                        ImageOwner {
                            workload_id: Uuid::new_v4(),
                            task_epoch: 1,
                            launch_attempt: 1,
                        },
                        &base,
                        None,
                        &CancellationToken::new(),
                    )
                    .await?;

                let (mut vm, identity) =
                    crate::images::guest_fixture::boot(tap.as_ref(), Some(&private.disk_path))?;
                let client = crate::images::guest_fixture::ready(&mut vm, &identity).await?;
                let filesystem = command.first().is_some_and(|value| value == "filesystem");
                let environment: Vec<_> = base
                    .process
                    .environment(&["FIRST=override".into()])?
                    .into_iter()
                    .map(|entry| {
                        let (name, value) = entry.split_once('=').unwrap();
                        (name.to_string(), value.to_string())
                    })
                    .collect();

                client
                    .configure(&mantissa_guest::model::Configuration {
                        command: base.process.arguments(&command)?,
                        environment,
                        directory: base.process.working_directory.clone(),
                        uid: if filesystem { 0 } else { base.process.uid },
                        gid: if filesystem { 0 } else { base.process.gid },
                        groups: base.process.supplementary_gids.clone(),
                        stop_signal: base.process.stop_signal,
                        limits: mantissa_guest::model::Limits {
                            cpu_millis: 1000,
                            memory_bytes: 64 << 20,
                            processes: 64,
                        },
                        ..crate::images::guest_fixture::configuration(&vm)
                    })
                    .await?;
                client.start().await?;

                let output = tokio::time::timeout(Duration::from_secs(10), async {
                    let mut cursor = 0;
                    let mut bytes = Vec::new();

                    loop {
                        let batch = client.logs(cursor, true).await?;
                        cursor = batch.next_cursor;

                        for entry in batch.entries {
                            bytes.extend(entry.bytes);
                        }

                        if batch.finished {
                            return anyhow::Ok(bytes);
                        }
                    }
                })
                .await??;

                let exited = tokio::time::timeout(Duration::from_secs(5), async {
                    let mut tick = tokio::time::interval(Duration::from_millis(10));

                    loop {
                        let status = client.inspect().await?;

                        if status.phase == mantissa_guest::model::Phase::Exited {
                            return anyhow::Ok(status);
                        }

                        tick.tick().await;
                    }
                })
                .await??;

                assert_eq!(
                    exited.exit_code,
                    0,
                    "guest fixture failed: {}",
                    String::from_utf8_lossy(&output)
                );

                if filesystem {
                    assert_eq!(output, b"image-filesystem-ok\n");
                } else {
                    let mode = command.first().map_or("process-default", String::as_str);
                    assert_eq!(
                        output,
                        format!("{mode}:override:retained:/work:1234:5678\n").as_bytes()
                    );

                    if std::env::var_os("MANTISSA_RUN_IMAGE_DOCKER_TESTS").is_some() {
                        let mut docker = tokio::process::Command::new("docker");
                        docker
                            .args(["run", "--rm", "--env", "FIRST=override"])
                            .arg(format!("{}/application@{}", registry.host, artifact.digest))
                            .args(&command);
                        let result = docker.output().await?;
                        assert!(
                            result.status.success(),
                            "Docker image fixture failed: {}",
                            String::from_utf8_lossy(&result.stderr)
                        );
                        assert_eq!(result.stdout, output);
                    }
                }

                drop((client, vm));
                cache.release(private.lease_id.unwrap()).await?;
            }

            anyhow::Ok(())
        })
        .await
}

struct ScratchMount(PathBuf);

impl Drop for ScratchMount {
    /// Unmounts only the test's bounded scratch filesystem after disk and worker handles close.
    fn drop(&mut self) {
        let result = std::process::Command::new("umount").arg(&self.0).status();
        assert!(
            result.is_ok_and(|status| status.success()),
            "unmount image scratch filesystem"
        );
    }
}

/// Physical ENOSPC must remove partial writable disks without losing their verified cached base.
#[tokio::test]
async fn image_cache_recovers_after_physical_disk_exhaustion() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (directory, config, mut runtime, database) = fixture(&registry);
    let scratch = directory.path().join("scratch");
    tokio::fs::create_dir(&scratch).await.unwrap();
    let status = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=48M", "tmpfs"])
        .arg(&scratch)
        .status()
        .unwrap();
    assert!(status.success());
    let _mount = ScratchMount(scratch.clone());
    runtime.cache_root = scratch.join("cache");
    runtime.state_root = scratch.join("state");
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();
    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();

    let error = cache
        .private_copy(
            ImageOwner {
                workload_id: Uuid::new_v4(),
                task_epoch: 1,
                launch_attempt: 1,
            },
            &base,
            None,
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();

    assert!(matches!(error, ImageError::Capacity(_)));
    assert!(cache.store.list().unwrap().is_empty());
    assert!(cache.leases.lock().is_empty());
    assert_eq!(cache.budget.reserved_bytes(), base.allocated_bytes);
    assert!(
        cache
            .cached(&artifact.digest, std::env::consts::ARCH)
            .await
            .unwrap()
            .is_some()
    );

    let client = session(&registry, &config).await;
    let (_, images, _) = client.resolve().await.unwrap();
    let layer = &images[0].manifest.layers[0];
    let filler = scratch.join("filler");
    let downloaded = scratch.join("downloaded-layer");
    {
        use std::io::Write;
        let mut file = std::fs::File::create(&filler).unwrap();
        let error = file.write_all(&vec![0; 32 << 20]).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(libc::ENOSPC));
    }

    let error = client.download(layer, &downloaded).await.unwrap_err();
    assert!(matches!(error, ImageError::Capacity(_)));
    let metadata = scratch.join("full-metadata.json");
    let error = write_json(&metadata, &json!({ "complete": true }))
        .await
        .unwrap_err();
    assert!(matches!(error, ImageError::Capacity(_)));

    tokio::fs::remove_file(&metadata).await.unwrap();
    tokio::fs::remove_file(&downloaded).await.unwrap();
    tokio::fs::remove_file(&filler).await.unwrap();

    client.download(layer, &downloaded).await.unwrap();
    assert_eq!(std::fs::metadata(downloaded).unwrap().len(), layer.size);
    drop(base);
    wait_for_cache_release(cache).await;
}

/// Startup charges an idle disk without reading its contents. The first callers
/// must reject damaged bytes and allow a fresh copy to replace them.
#[tokio::test]
async fn image_cache_rebuilds_corrupt_unowned_completed_disks() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database.clone())
        .await
        .unwrap();
    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();
    let disk = base.disk_path.clone();
    let bytes = base.allocated_bytes;
    drop(base);
    wait_for_cache_release(cache).await;

    damage_disk(&disk);

    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();

    assert!(disk.exists(), "startup eagerly discarded the idle disk");
    assert_eq!(cache.budget.reserved_bytes(), bytes);

    let (first, second) = tokio::join!(
        cache.cached(&artifact.digest, std::env::consts::ARCH),
        cache.cached(&artifact.digest, std::env::consts::ARCH),
    );

    assert!(first.unwrap().is_none(), "returned a damaged disk");
    assert!(
        second.unwrap().is_none(),
        "a second caller bypassed verification"
    );
    assert_eq!(cache.budget.reserved_bytes(), bytes);

    let rebuilt = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();

    assert_eq!(rebuilt.manifest_digest, artifact.digest);
    assert_eq!(cache.budget.reserved_bytes(), rebuilt.allocated_bytes);
}

/// Cancelling the final caller kills the complete tool process tree before staging and charges disappear.
#[tokio::test]
async fn image_cache_reaps_cancelled_worker_processes_before_releasing_storage() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (directory, mut config, runtime, database) = fixture(&registry);
    let tool = directory.path().join("blocked-umoci");
    let script = r#"#!/usr/bin/bash
/usr/bin/env > /output/worker.environment
/usr/bin/readlink /proc/self/ns/net > /output/worker.network
/usr/bin/readlink /proc/self/ns/mnt > /output/worker.mount
/usr/bin/readlink /proc/self/ns/pid > /output/worker.namespace
/usr/bin/cat /proc/self/status > /output/worker.status
/usr/bin/cat /proc/1/comm > /output/worker.init

if [[ -e /sys/fs/cgroup || -e /root || -e /old-root ]]
then
    echo 'worker can access host paths' >&2
    exit 23
fi

if [[ -w /input/request.json || -w /tools/mke2fs || -w /usr || -w / ]]
then
    echo 'worker can write outside its output directory' >&2
    exit 24
fi

printf '%s\n' "$$" > /output/worker.pid
/usr/bin/sleep 600 &
wait
"#;
    tokio::fs::write(&tool, script).await.unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755))
            .await
            .unwrap();
    }
    config.umoci = tool;
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();
    let active_cache = cache.clone();
    let manifest = artifact.digest.clone();
    let client = session(&registry, &config).await;
    let active = tokio::spawn(async move {
        active_cache
            .prepare(manifest, std::env::consts::ARCH.into(), client, None)
            .await
    });
    let stage = tokio::time::timeout(Duration::from_secs(10), async {
        let mut tick = tokio::time::interval(Duration::from_millis(10));

        loop {
            let mut stages = tokio::fs::read_dir(runtime.cache_root.join("staging"))
                .await
                .unwrap();

            while let Some(stage) = stages.next_entry().await.unwrap() {
                if stage.path().join("output/worker.pid").exists() {
                    return stage.path();
                }
            }

            tick.tick().await;
        }
    })
    .await
    .unwrap();
    let environment = tokio::fs::read_to_string(stage.join("output/worker.environment"))
        .await
        .unwrap();
    assert!(!environment.contains("DOCKER_CONFIG="));
    assert!(!environment.contains("HOME="));
    assert!(!environment.contains("MANTISSA_"));

    for (record, namespace) in [("network", "net"), ("mount", "mnt"), ("namespace", "pid")] {
        let isolated = tokio::fs::read_to_string(stage.join(format!("output/worker.{record}")))
            .await
            .unwrap();
        assert_ne!(
            isolated.trim(),
            std::fs::read_link(format!("/proc/self/ns/{namespace}"))
                .unwrap()
                .to_str()
                .unwrap()
        );
    }

    let status = tokio::fs::read_to_string(stage.join("output/worker.status"))
        .await
        .unwrap();

    // The unpacker needs only ownership, file-mode, and file-capability operations.
    // Keep Linux capability numbers beside their names rather than hiding the grants
    // inside an unexplained hexadecimal mask.
    let allowed_capabilities = [
        ("CAP_CHOWN", 0),
        ("CAP_DAC_OVERRIDE", 1),
        ("CAP_FOWNER", 3),
        ("CAP_FSETID", 4),
        ("CAP_SETFCAP", 31),
    ];
    let expected_mask = allowed_capabilities
        .iter()
        .fold(0u64, |mask, (_, number)| mask | (1 << number));

    for name in ["CapPrm:", "CapEff:", "CapBnd:"] {
        let value = status
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap();
        let actual_mask = u64::from_str_radix(value.trim(), 16).expect("Linux capability mask");

        assert_eq!(
            actual_mask, expected_mask,
            "{name} must contain only {allowed_capabilities:?}:\n{status}"
        );
    }

    assert!(status.lines().any(|line| line == "NoNewPrivs:\t1"));
    let init = tokio::fs::read_to_string(stage.join("output/worker.init"))
        .await
        .unwrap();
    assert_eq!(init.trim(), "mantissa");

    assert!(cache.budget.reserved_bytes() > 0);
    active.abort();
    let _ = active.await;
    tokio::time::timeout(Duration::from_secs(10), async {
        while !cache.jobs.lock().is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    assert_eq!(cache.budget.reserved_bytes(), 0);
    assert!(
        tokio::fs::read_dir(runtime.cache_root.join("staging"))
            .await
            .unwrap()
            .next_entry()
            .await
            .unwrap()
            .is_none()
    );
    let mut groups = tokio::fs::read_dir(&cache.workers.group).await.unwrap();

    while let Some(group) = groups.next_entry().await.unwrap() {
        assert!(
            !group.file_type().await.unwrap().is_dir(),
            "cancelled worker cgroup remains"
        );
    }
}

/// The kernel's worker memory limit must produce a capacity error and leave no partial disk.
#[tokio::test]
async fn image_cache_reports_worker_memory_exhaustion_without_losing_storage_ownership() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (directory, mut config, mut runtime, database) = fixture(&registry);
    let scratch = directory.path().join("scratch");
    tokio::fs::create_dir(&scratch).await.unwrap();
    let status = std::process::Command::new("mount")
        .args(["-t", "tmpfs", "-o", "size=128M", "tmpfs"])
        .arg(&scratch)
        .status()
        .unwrap();
    assert!(status.success());
    let _mount = ScratchMount(scratch.clone());
    runtime.cache_root = scratch.join("cache");
    runtime.state_root = scratch.join("state");
    runtime.preparation_memory_bytes = 32 << 20;
    config.disk_headroom_bytes = 64 << 20;
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();

    let error = cache
        .prepare(
            artifact.digest,
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap_err();

    assert!(
        matches!(error, ImageError::Capacity(_)),
        "unexpected worker failure: {error}"
    );
    assert_eq!(cache.budget.reserved_bytes(), 0);
    assert!(cache.entries.lock().is_empty());
    assert!(cache.store.list().unwrap().is_empty());
    wait_for_cache_release(cache).await;
}

/// Failed eviction must stop cache hits and retain its byte charge until the files are removed.
#[tokio::test(flavor = "current_thread")]
async fn image_cache_keeps_failed_evictions_unavailable_and_charged() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();
    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();
    let bytes = base.allocated_bytes;
    let directory = base.disk_path.parent().unwrap().to_path_buf();
    drop(base);

    // A damaged entry which is now a regular file makes directory cleanup fail after eviction.
    std::fs::remove_dir_all(&directory).unwrap();
    std::fs::write(&directory, b"damaged cache entry").unwrap();

    assert!(cache.reserve(runtime.storage_limit_bytes).await.is_err());
    assert!(cache.entries.lock().is_empty());
    assert!(
        cache
            .cached(&artifact.digest, std::env::consts::ARCH)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(cache.budget.reserved_bytes(), bytes);
    let retired = cache.pending_cleanup.lock()[0].path.clone();
    assert!(retired.is_file());
    assert!(!directory.exists());

    std::fs::remove_file(retired).unwrap();
    let reservation = cache.reserve(runtime.storage_limit_bytes).await.unwrap();
    assert!(cache.pending_cleanup.lock().is_empty());
    drop(reservation);
    assert_eq!(cache.budget.reserved_bytes(), 0);

    let rebuilt = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();
    assert_eq!(rebuilt.manifest_digest, artifact.digest);
    assert!(rebuilt.disk_path.is_file());
}

/// An abandoned reply must finish cleanup before a retry can receive the same launch's disk.
#[tokio::test(flavor = "current_thread")]
async fn image_cache_cancelled_delivery_cannot_delete_a_retried_launch_disk() {
    if !enabled() {
        return;
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (_directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database)
        .await
        .unwrap();
    let base = cache
        .prepare(
            artifact.digest,
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await
        .unwrap();
    let owner = ImageOwner {
        workload_id: Uuid::new_v4(),
        task_epoch: 1,
        launch_attempt: 1,
    };
    let first_cancellation = CancellationToken::new();
    let mut first = Box::pin(cache.private_copy(owner, &base, None, &first_cancellation));
    assert!(futures::poll!(first.as_mut()).is_pending());
    let unclaimed =
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if let Some(id) = cache.leases.lock().values().find_map(|(record, _)| {
                    (record.state == LeaseState::Writable).then_some(record.id)
                }) {
                    return id;
                }

                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();

    // The result is buffered in the reply channel because the first caller has not polled again.
    assert!(
        cache.copy_lock(owner).try_lock().is_err(),
        "unconfirmed disk delivery released ownership before cancellation cleanup ended"
    );

    // A different launch can finish while the first caller still has a disk to acknowledge.
    let independent_owner = ImageOwner {
        workload_id: Uuid::new_v4(),
        ..owner
    };
    let independent_cancellation = CancellationToken::new();
    let independent = tokio::time::timeout(
        Duration::from_secs(10),
        cache.private_copy(independent_owner, &base, None, &independent_cancellation),
    )
    .await
    .expect("an unrelated launch should not wait for the first disk to be acknowledged")
    .expect("prepare independent launch disk");
    let independent_lease = independent.lease_id.expect("independent disk lease");
    assert_ne!(independent_lease, unclaimed);
    cache
        .release(independent_lease)
        .await
        .expect("release independent disk");

    // Retrying the first launch must wait for its abandoned disk to be removed.
    let second_cancellation = CancellationToken::new();
    let mut second = Box::pin(cache.private_copy(owner, &base, None, &second_cancellation));
    assert!(futures::poll!(second.as_mut()).is_pending());
    drop(first);
    let received = tokio::time::timeout(Duration::from_secs(10), second)
        .await
        .unwrap()
        .unwrap();

    assert_ne!(received.lease_id, Some(unclaimed));
    assert!(received.disk_path.exists());
    assert!(!cache.instances.join(unclaimed.to_string()).exists());
    assert_eq!(cache.leases.lock().len(), 1);
    {
        let leases = cache.leases.lock();
        let (record, _) = leases
            .get(&received.lease_id.unwrap())
            .expect("retried launch retains its disk lease");

        assert!(
            record.state == LeaseState::Writable,
            "retried launch received an incomplete private disk"
        );
    }

    cache.release(received.lease_id.unwrap()).await.unwrap();
}

/// Failed restores must leave the saved disk charged and available for a later input.
#[tokio::test]
async fn firecracker_session_rejects_unverified_foreign_and_damaged_disks() -> anyhow::Result<()> {
    use crate::secrets::crypto::SecretKeyring;
    use crate::secrets::master_key::envelope::PassphraseProvider;
    use crate::store::local::SecretMasterStore;
    use std::os::unix::fs::FileExt;

    if !enabled() {
        return Ok(());
    }

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&artifact).await;
    let (directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database).await?;
    let base = cache
        .prepare(
            artifact.digest.clone(),
            std::env::consts::ARCH.into(),
            session(&registry, &config).await,
            None,
        )
        .await?;

    let first = ImageOwner {
        workload_id: Uuid::new_v4(),
        task_epoch: 1,
        launch_attempt: 1,
    };
    let second = ImageOwner {
        workload_id: Uuid::new_v4(),
        ..first
    };
    let session_id = Uuid::new_v4();
    let volume_id = VolumeId::new(Uuid::new_v4())?;
    let generation = VolumeGeneration::new(1)?;
    let workspace = ReplicaKey::new(volume_id, generation);
    let initial = SessionDisk {
        session_id,
        restore_run_id: None,
        volumes: vec![workspace],
    };
    let restore = SessionDisk {
        restore_run_id: Some(first.workload_id),
        ..initial.clone()
    };
    let cancellation = CancellationToken::new();

    let disk = cache
        .private_copy(first, &base, Some(initial.clone()), &cancellation)
        .await?;

    // A retry cannot change which disk the launch started from.
    let different_source = SessionDisk {
        restore_run_id: Some(Uuid::new_v4()),
        ..initial
    };
    let changed_source = cache
        .private_copy(first, &base, Some(different_source), &cancellation)
        .await;
    assert!(matches!(changed_source, Err(ImageError::Verification(_))));

    let id = disk.lease_id.expect("private lease");
    let path = disk.disk_path.clone();
    drop(disk);

    cache.retain(id, first).await?;
    cache.release(id).await?;

    let unverified = cache
        .private_copy(second, &base, Some(restore.clone()), &cancellation)
        .await;
    assert!(matches!(unverified, Err(ImageError::Verification(_))));

    assert!(
        cache.pin_session_snapshot(session_id, first).is_err(),
        "unverified save was exportable"
    );

    drop(base);
    wait_for_cache_release(cache).await;

    // Reopen the database with a retained disk and no runtime records.
    let database = Arc::new(Database::open(directory.path().join("state.redb"))?);
    let provider = Arc::new(PassphraseProvider::for_test()?);
    let keys = SecretMasterStore::new(database.clone(), provider)?;
    let keyring = SecretKeyring::new(keys.clone(), keys.ensure_current()?);
    let cache = DiskCache::open(config.clone(), &runtime, database).await?;
    cache.release_orphans(&Default::default()).await?;
    cache.verify(session_id, first).await?;
    let base = cache
        .cached(&artifact.digest, std::env::consts::ARCH)
        .await?
        .expect("retained base");
    let charged = 2 * base.allocated_bytes;
    assert_eq!(cache.budget.reserved_bytes(), charged);

    // After a restart the local lease still identifies the original storage.
    // Reusing the name of a deleted or rebuilt volume cannot restore this turn.
    let replacement = ReplicaKey::new(VolumeId::new(Uuid::new_v4())?, generation);
    let rebuilt = ReplicaKey::new(volume_id, VolumeGeneration::new(2)?);
    for (change, volumes) in [
        ("removed", vec![]),
        ("replaced", vec![replacement]),
        ("rebuilt", vec![rebuilt]),
    ] {
        let changed = SessionDisk {
            volumes,
            ..restore.clone()
        };
        let result = cache
            .private_copy(second, &base, Some(changed), &cancellation)
            .await;

        assert!(
            matches!(result, Err(ImageError::Verification(_))),
            "restored a disk after its workspace was {change}"
        );
        assert_eq!(cache.budget.reserved_bytes(), charged);
    }

    let foreign = SessionDisk {
        session_id: Uuid::new_v4(),
        ..restore.clone()
    };
    let stale = ImageOwner {
        launch_attempt: 2,
        ..first
    };
    let wrong_session = cache
        .private_copy(second, &base, Some(foreign.clone()), &cancellation)
        .await;
    assert!(matches!(wrong_session, Err(ImageError::Verification(_))));
    assert!(cache.discard(session_id, stale).await.is_err());

    assert!(
        cache
            .pin_session_snapshot(foreign.session_id, first)
            .is_err(),
        "another session could export the disk"
    );

    assert!(
        cache.pin_session_snapshot(session_id, stale).is_err(),
        "a different launch attempt could export the disk"
    );

    let other_epoch = ImageOwner {
        task_epoch: first.task_epoch + 1,
        ..first
    };
    assert!(
        cache.pin_session_snapshot(session_id, other_epoch).is_err(),
        "a different task epoch could export the disk"
    );

    // A close or a successful replacement must wait for the export reader.
    let pinned = cache.pin_session_snapshot(session_id, first)?;
    let discard = cache.discard(session_id, first).await;
    assert!(matches!(discard, Err(ImageError::Capacity(_))));
    assert!(path.exists());
    drop(pinned);

    let remaining = cache.reserve(runtime.storage_limit_bytes - charged).await?;
    let export = cache
        .pin_session_snapshot(session_id, first)?
        .stage(keyring.clone())
        .await;
    assert!(export.is_err(), "snapshot bypassed the storage budget");
    drop(export);

    let full = cache
        .private_copy(second, &base, Some(restore.clone()), &cancellation)
        .await;
    assert!(matches!(full, Err(ImageError::Capacity(_))));
    drop(remaining);

    let snapshot = cache
        .pin_session_snapshot(session_id, first)?
        .stage(keyring.clone())
        .await?;
    check_snapshot_downloads(snapshot, &keyring).await?;

    interrupt_restore(&cache, &base, second, &restore, first).await?;
    tokio::task::LocalSet::new()
        .run_until(interrupt_publication(&cache, session_id, first, &keyring))
        .await?;
    assert_eq!(cache.budget.reserved_bytes(), charged);

    // Change the contents without changing the length. Only the digest can detect this.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)?
        .write_all_at(b"changed", 0)?;
    let corrupt = cache
        .private_copy(second, &base, Some(restore.clone()), &cancellation)
        .await;
    assert!(matches!(corrupt, Err(ImageError::Verification(_))));
    assert_eq!(cache.budget.reserved_bytes(), charged);

    let export = cache
        .pin_session_snapshot(session_id, first)?
        .stage(keyring)
        .await;
    let error = export.err().expect("modified disk was exportable");
    assert!(error.to_string().contains("digest changed"));
    assert_eq!(cache.budget.reserved_bytes(), charged);
    assert_eq!(std::fs::read_dir(cache.root.join("staging"))?.count(), 0);
    assert_eq!(cache.store.list()?.len(), 1);

    drop(keys);

    // Loss of the base must leave the session's disk accounted for and removable.
    let bytes = base.allocated_bytes;
    std::fs::remove_file(&base.disk_path)?;
    drop(base);
    wait_for_cache_release(cache).await;

    let database = Arc::new(Database::open(directory.path().join("state.redb"))?);
    let cache = DiskCache::open(config, &runtime, database).await?;
    assert_eq!(cache.budget.reserved_bytes(), bytes);
    assert!(cache.verify(session_id, first).await.is_err());

    cache.discard(session_id, first).await?;
    assert!(!path.exists());
    assert_eq!(cache.budget.reserved_bytes(), 0);

    Ok(())
}

/// Count requests at the registry so a cache hit cannot hide a duplicate
/// download. Use a second cache with no access to the publisher's base.
async fn check_snapshot_downloads(
    mut snapshot: StagedSnapshot,
    keyring: &crate::secrets::crypto::SecretKeyring,
) -> anyhow::Result<()> {
    use crate::images::fixtures::digest;
    use std::io::Read;

    let mut layer = Vec::new();
    snapshot.disk.read_to_end(&mut layer)?;
    let disk = format!("/v2/application/blobs/{}", snapshot.layer.digest);
    let artifact = Artifact {
        digest: digest(&snapshot.manifest),
        manifest: snapshot.manifest,
        blobs: BTreeMap::from([
            (digest(&snapshot.config), snapshot.config),
            (snapshot.layer.digest, layer),
        ]),
    };
    let registry = Registry::start(&artifact).await;
    let (_directory, config, runtime, database) = fixture(&registry);
    let cache = DiskCache::open(config.clone(), &runtime, database.clone()).await?;
    let requests = || registry.state.blob_requests.load(AtomicOrdering::Relaxed);

    let external = session(&registry, &config).await;
    assert!(
        matches!(external.resolve().await, Err(ImageError::Authorization(_))),
        "an external image used the snapshot preparation path"
    );
    assert_eq!(requests(), 0, "external image fetched the private config");

    // Give only the simulated cluster reads the same keys as the publisher.
    let prepare = async |cache: &Arc<DiskCache>| {
        let mut client = session(&registry, &config).await;
        client.snapshot_keys = Some(keyring.clone());

        cache
            .prepare(
                artifact.digest.clone(),
                std::env::consts::ARCH.into(),
                client,
                None,
            )
            .await
    };

    // Leave room for the encrypted layer but too little for the expanded disk.
    let occupied = cache
        .reserve(runtime.storage_limit_bytes - 24 * MIB)
        .await?;
    assert!(matches!(
        prepare(&cache).await,
        Err(ImageError::Capacity(_))
    ));
    assert_eq!(requests(), 1, "only the configuration should be fetched");
    drop(occupied);
    assert_eq!(cache.budget.reserved_bytes(), 0);

    // Stop the last waiter after it owns a reservation and has requested
    // the disk. Let the configuration response through first.
    let resume = Arc::new(Notify::new());
    *registry.state.pause_blobs.lock() = Some(resume.clone());
    {
        let download = prepare(&cache);
        tokio::pin!(download);
        let requested_disk = async {
            registry.state.requested.notified().await;
            resume.notify_one();
            registry.state.requested.notified().await;
        };
        tokio::select! {
            result = &mut download => {
                anyhow::bail!("download finished before interruption: {result:?}")
            }
            result = tokio::time::timeout(Duration::from_secs(10), requested_disk) => result?,
        }
        assert!(cache.budget.reserved_bytes() > 0);
    }
    wait_for_cache_release(cache).await;
    *registry.state.pause_blobs.lock() = None;
    resume.notify_one();

    // Reopen the worker cache while the holder is missing the disk.
    // Neither attempt may leave a usable image or charge the next retry.
    let cache = DiskCache::open(config.clone(), &runtime, database).await?;
    assert_eq!(cache.budget.reserved_bytes(), 0);
    assert!(registry.state.content.lock().remove(&disk).is_some());
    assert!(prepare(&cache).await.is_err(), "restored a missing layer");
    assert!(cache.entries.lock().is_empty());
    assert_eq!(cache.budget.reserved_bytes(), 0);
    assert_eq!(std::fs::read_dir(cache.root.join("staging"))?.count(), 0);

    registry.publish(&artifact);
    let before = requests();
    let (review, implementation, tests) =
        tokio::try_join!(prepare(&cache), prepare(&cache), prepare(&cache))?;
    assert_eq!(requests() - before, 2, "expected one config and one layer");
    assert_eq!(review.disk_path, implementation.disk_path);
    assert_eq!(review.disk_path, tests.disk_path);
    assert_eq!(cache.budget.reserved_bytes(), review.allocated_bytes);

    Ok(())
}

/// Interrupt a real upload after the configuration blob. The tag must remain
/// free for a retry, and changing views during staging must stop that retry.
async fn interrupt_publication(
    cache: &Arc<DiskCache>,
    session_id: Uuid,
    owner: ImageOwner,
    keyring: &crate::secrets::crypto::SecretKeyring,
) -> anyhow::Result<()> {
    use crate::cluster::ClusterViewId;
    use crate::server::headless::HeadlessNode;
    use crate::store::replicated::registry_catalog::RepositoryPlacement;

    let source = SnapshotSource::for_session(session_id, owner);
    let (node, registry) = HeadlessNode::registry_fixture(57)
        .await
        .map_err(|error| anyhow::anyhow!("start snapshot registry: {error}"))?;
    let topology = &node.controllers.topology;
    let view = topology.active_cluster_view();
    let catalog = topology.registry_catalog();
    let repository = "snapshots/setup";
    let name = "snapshots/setup:v1";
    let placement = RepositoryPlacement {
        revision: 0,
        owner: node.id,
        required_replicas: catalog.replica_target(),
        holders: [node.id].into(),
    };
    catalog
        .install_placement(view, repository, placement)
        .await?;

    // A caller cannot use a disk pinned for one session to satisfy another
    // session's publication, even if the launch IDs are identical.
    let other_source = SnapshotSource::for_session(Uuid::new_v4(), owner);
    let pinned = cache.pin_session_snapshot(session_id, owner)?;
    let mismatch = registry
        .publish_snapshot(view, name, other_source, pinned.stage(keyring.clone()))
        .await;
    assert!(
        mismatch.is_err(),
        "published a disk under another session's identity"
    );
    assert!(catalog.resolve_tag(view, repository, "v1")?.is_none());

    let stage = async {
        let snapshot = cache
            .pin_session_snapshot(session_id, owner)?
            .stage(keyring.clone())
            .await?;
        assert_eq!(std::fs::read_dir(cache.root.join("staging"))?.count(), 0);
        snapshot.disk.set_len(snapshot.layer.size - 1)?;

        Ok(snapshot)
    };
    let failed = registry.publish_snapshot(view, name, source, stage).await;
    assert!(failed.is_err(), "published a truncated layer");
    assert!(catalog.resolve_tag(view, repository, "v1")?.is_none());

    let next = ClusterViewId::new(view.cluster_id, view.epoch + 1);
    let change_view = async {
        let snapshot = cache
            .pin_session_snapshot(session_id, owner)?
            .stage(keyring.clone())
            .await?;
        topology.install_cluster_view(next, Default::default());

        Ok(snapshot)
    };
    let stale = registry
        .publish_snapshot(view, name, source, change_view)
        .await;
    assert_eq!(
        topology.active_cluster_view(),
        next,
        "retry never reached staging"
    );
    assert!(stale.is_err(), "published across a view change");
    assert!(catalog.resolve_tag(next, repository, "v1")?.is_none());

    // A proposed split can also freeze the catalog during staging while
    // the publisher still sees the original view.
    topology.install_cluster_view(view, Default::default());
    assert!(catalog.resolve_tag(view, repository, "v1")?.is_none());

    let freeze = async {
        let snapshot = cache
            .pin_session_snapshot(session_id, owner)?
            .stage(keyring.clone())
            .await?;
        catalog.freeze_for_transition(view, Uuid::new_v4()).await?;

        Ok(snapshot)
    };
    let frozen = registry.publish_snapshot(view, name, source, freeze).await;
    let error = frozen.err().expect("published after the split freeze");
    assert!(matches!(
        error.downcast_ref(),
        Some(mantissa_registry::Error::Unavailable)
    ));
    assert!(catalog.resolve_tag(view, repository, "v1")?.is_none());

    node.shutdown().await?;
    Ok(())
}

/// Hold the worker permits until the copy owns both its source and its new lease.
/// Discard must wait for the copy to release its reference even on cancellation.
async fn interrupt_restore(
    cache: &Arc<DiskCache>,
    base: &PreparedImage,
    owner: ImageOwner,
    restore: &SessionDisk,
    source: ImageOwner,
) -> anyhow::Result<()> {
    let _workers = cache
        .workers
        .permits
        .acquire_many(cache.workers.permits.available_permits() as u32)
        .await?;
    let interrupted = CancellationToken::new();
    let copy = cache.private_copy(owner, base, Some(restore.clone()), &interrupted);
    tokio::pin!(copy);
    tokio::time::timeout(Duration::from_secs(5), async {
        while cache.leases.lock().is_empty() {
            tokio::select! {
                result = &mut copy => panic!("copy finished before a worker was available: {result:?}"),
                _ = tokio::task::yield_now() => {}
            }
        }
    }).await?;

    assert!(matches!(
        cache.discard(restore.session_id, source).await,
        Err(ImageError::Capacity(_))
    ));
    interrupted.cancel();
    assert!(matches!(copy.await, Err(ImageError::Cancelled)));

    Ok(())
}
