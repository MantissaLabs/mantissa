use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::Instant;

use super::ImageOwner;
use mantissa_store::database::Database;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tokio::sync::{OnceCell, Semaphore, watch};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::config::MicrovmRuntimeConfig;
use crate::images::preparation::{ImageProcess, PREPARATION_FORMAT};
use crate::runtime::records::PreparedImage;
use crate::runtime::resources::{RuntimeStorageBudget, RuntimeStorageReservation};

use super::config::ImagesConfig;
use super::leases::{LeaseRecord, LeaseState};
use super::registry::RegistrySession;
use super::worker::WorkerPool;
use super::{ImageError, ImageResult};
use crate::store::local::images::ImageLeaseStore;

mod build;
mod copies;
mod saved;
mod snapshot;

pub(super) use snapshot::SnapshotConfig;
pub(crate) use snapshot::{PinnedSnapshot, SnapshotSource, StagedSnapshot};

const MIB: u64 = 1024 * 1024;

/// Shared preparation stages describe actual cache work without carrying workload secrets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparationPhase {
    Downloading,
    Verifying,
    Preparing,
}

impl PreparationPhase {
    /// Supplies concrete deployment progress while the existing workload phase remains Pulling.
    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::Downloading => "downloading application image",
            Self::Verifying => "verifying application layers",
            Self::Preparing => "preparing application filesystem",
        }
    }
}

/// One verified artifact completion marker, published atomically with its read-only disk.
#[derive(Clone, Serialize, Deserialize)]
struct Metadata {
    key: String,
    manifest: String,
    architecture: String,
    format: u32,
    disk_bytes: u64,
    disk_digest: String,
    filesystem_uuid: String,
    process: ImageProcess,
}

struct Entry {
    image: PreparedImage,
    used: Instant,
    verification: Option<Arc<DiskVerification>>,
}

/// Concurrent launches share one digest check when they first reuse an idle disk after restart.
struct DiskVerification {
    expected: String,
    valid: OnceCell<bool>,
}

struct Job {
    result: watch::Sender<Option<ImageResult<PreparedImage>>>,
    waiters: AtomicUsize,
    cancellation: CancellationToken,
    progress: watch::Sender<PreparationPhase>,
}

/// A node owns one cache, preparation pool, and physical-byte budget across all workloads.
pub struct DiskCache {
    root: PathBuf,
    instances: PathBuf,
    configuration: Arc<ImagesConfig>,
    budget: RuntimeStorageBudget,
    workers: WorkerPool,
    waiters: Arc<Semaphore>,
    entries: Mutex<BTreeMap<String, Entry>>,
    jobs: Mutex<HashMap<String, Arc<Job>>>,

    // VM cleanup looks up a lease ID. Sessions look up a producing run ID.
    leases: Mutex<HashMap<Uuid, (LeaseRecord, PreparedImage)>>,
    saved: Mutex<HashMap<Uuid, (LeaseRecord, saved::SavedImage)>>,
    copy_locks: Mutex<HashMap<ImageOwner, Weak<tokio::sync::Mutex<()>>>>,
    store: ImageLeaseStore,
    pending_cleanup: Mutex<Vec<Staging>>,
    _lock: std::fs::File,
}

struct Staging {
    path: PathBuf,
    reservations: Vec<RuntimeStorageReservation>,
    // An evicted base keeps its byte reservation until its directory has been removed.
    _evicted_image: Option<PreparedImage>,
}

struct Waiter {
    cache: Weak<DiskCache>,
    job: Arc<Job>,
}

impl Drop for Waiter {
    /// Cancels shared preparation only when its last interested caller leaves.
    fn drop(&mut self) {
        if let Some(cache) = self.cache.upgrade() {
            let _jobs = cache.jobs.lock();
            if self.job.waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
                self.job.cancellation.cancel();
            }
        }
    }
}

impl DiskCache {
    /// Restores all durable image references before allowing new allocation or eviction.
    pub async fn open(
        configuration: ImagesConfig,
        runtime: &MicrovmRuntimeConfig,
        database: Arc<Database>,
    ) -> ImageResult<Arc<Self>> {
        use std::os::fd::AsRawFd;
        let configuration = Arc::new(configuration);

        for path in [&runtime.cache_root, &runtime.state_root] {
            tokio::fs::create_dir_all(path).await.map_err(cache_io)?;
            if tokio::fs::symlink_metadata(path)
                .await
                .map_err(cache_io)?
                .file_type()
                .is_symlink()
            {
                return Err(ImageError::Preparation(
                    "image roots cannot be symlinks".into(),
                ));
            }

            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                tokio::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    .await
                    .map_err(cache_io)?;
            }
        }

        let root = runtime.cache_root.canonicalize().map_err(cache_io)?;
        let instances = runtime
            .state_root
            .canonicalize()
            .map_err(cache_io)?
            .join("images");

        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(root.join("cache.lock"))
            .map_err(cache_io)?;
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(ImageError::Preparation(
                "image cache is already owned by another daemon".into(),
            ));
        }

        let workers = WorkerPool::new(
            configuration.clone(),
            &root,
            runtime.preparation_cpu_millis,
            runtime.preparation_memory_bytes,
            runtime.max_parallel_preparations,
        )
        .await?;

        for path in [
            root.join("entries"),
            root.join("staging"),
            instances.clone(),
        ] {
            tokio::fs::create_dir_all(path).await.map_err(cache_io)?;
        }

        let cache = Arc::new(Self {
            root,
            instances,
            configuration: configuration.clone(),
            budget: RuntimeStorageBudget::new(runtime.storage_limit_bytes),
            workers,
            waiters: Arc::new(Semaphore::new(configuration.max_waiters)),
            entries: Mutex::new(BTreeMap::new()),
            jobs: Mutex::new(HashMap::new()),
            leases: Mutex::new(HashMap::new()),
            saved: Mutex::new(HashMap::new()),
            copy_locks: Mutex::new(HashMap::new()),
            store: ImageLeaseStore::new(database).map_err(cache_io)?,
            pending_cleanup: Mutex::new(Vec::new()),
            _lock: lock,
        });
        cache.restore().await?;

        Ok(cache)
    }

    /// Restore the storage charges and ownership of base, writable and saved disks.
    async fn restore(&self) -> ImageResult<()> {
        let mut records = self.store.list().map_err(cache_io)?;

        for record in records
            .iter()
            .filter(|record| record.state == LeaseState::Preparing)
        {
            self.remove_disk(record.id).await?;
        }

        records.retain(|record| record.state != LeaseState::Preparing);
        let leased: HashSet<_> = records
            .iter()
            .map(|record| record.cache_key.as_str())
            .collect();
        let required_by_vms: HashSet<_> = records
            .iter()
            .filter(|record| record.state == LeaseState::Writable)
            .map(|record| record.cache_key.as_str())
            .collect();

        let mut directories = tokio::fs::read_dir(self.root.join("entries"))
            .await
            .map_err(cache_io)?;

        while let Some(directory) = directories.next_entry().await.map_err(cache_io)? {
            let key = directory.file_name().to_string_lossy().into_owned();
            validate_key(&key)?;

            let in_use = leased.contains(key.as_str());
            let entry = match self.restore_base(&directory.path(), &key, in_use).await {
                Ok(entry) => entry,
                Err(error) if required_by_vms.contains(key.as_str()) => return Err(error),
                Err(error) => {
                    tracing::warn!(cache_key = %key, %error, "discarding an invalid prepared disk with no VM owner");
                    tokio::fs::remove_dir_all(directory.path())
                        .await
                        .map_err(cache_io)?;
                    continue;
                }
            };

            self.entries.lock().insert(key, entry);
        }

        for record in records {
            validate_key(&record.cache_key)?;
            let reservation = self.budget.restore(record.disk_bytes).map_err(|_| {
                ImageError::Verification("restored private disk accounting overflow".into())
            })?;
            let base = self
                .entries
                .lock()
                .get(&record.cache_key)
                .filter(|entry| entry.image.allocated_bytes == record.disk_bytes)
                .map(|entry| entry.image.clone());

            // A missing base prevents this session from restoring. Keep the saved
            // disk charged and let other sessions and VMs recover independently.
            let Some(base) = base else {
                if record.state == LeaseState::Writable {
                    return Err(ImageError::Verification(
                        "VM disk has no matching base image".into(),
                    ));
                }

                self.restore_saved(
                    record,
                    saved::SavedImage::MissingBase {
                        _reservation: reservation,
                    },
                )?;
                continue;
            };

            let path = self
                .instances
                .join(record.id.to_string())
                .join("application.ext4");
            let image = base.private_copy(record.id, record.session.clone(), path, reservation);

            if record.state != LeaseState::Writable {
                self.restore_saved(record, saved::SavedImage::Available(image))?;
                continue;
            }

            let metadata = tokio::fs::symlink_metadata(&image.disk_path)
                .await
                .map_err(cache_io)?;
            if !metadata.is_file() || metadata.len() != record.disk_bytes {
                return Err(ImageError::Verification("owned writable disk size".into()));
            }

            self.leases.lock().insert(record.id, (record, image));
        }

        let mut staging = tokio::fs::read_dir(self.root.join("staging"))
            .await
            .map_err(cache_io)?;

        while let Some(directory) = staging.next_entry().await.map_err(cache_io)? {
            tokio::fs::remove_dir_all(directory.path())
                .await
                .map_err(cache_io)?;
        }

        Ok(())
    }

    /// Account for every cached disk at startup. Only a VM or saved session needs
    /// its base verified before recovery can finish.
    async fn restore_base(&self, directory: &Path, key: &str, in_use: bool) -> ImageResult<Entry> {
        if !tokio::fs::symlink_metadata(directory)
            .await
            .map_err(cache_io)?
            .is_dir()
        {
            return Err(ImageError::Verification(
                "cache entry is not a directory".into(),
            ));
        }

        let metadata: Metadata = read_json(&directory.join("metadata.json")).await?;
        if metadata.key != key || metadata.format != PREPARATION_FORMAT {
            return Err(ImageError::Verification(
                "prepared image completion marker".into(),
            ));
        }
        crate::workload::execution::validate_digest(&metadata.manifest)
            .map_err(|_| ImageError::Verification("cache source manifest digest".into()))?;
        if !["x86_64", "aarch64"].contains(&metadata.architecture.as_str())
            || Uuid::parse_str(&metadata.filesystem_uuid).is_err()
        {
            return Err(ImageError::Verification(
                "cache architecture or filesystem identity".into(),
            ));
        }

        let path = directory.join("application.ext4");
        let verification = if in_use {
            verify_base_disk(&path, metadata.disk_bytes, &metadata.disk_digest).await?;
            None
        } else {
            // Check the file type and length before charging storage. Reading all
            // the contents here would make startup slower as the cache grows.
            open_disk(&path, metadata.disk_bytes).await?;
            crate::workload::execution::validate_digest(&metadata.disk_digest)
                .map_err(|_| ImageError::Verification("prepared disk digest".into()))?;

            Some(Arc::new(DiskVerification {
                expected: metadata.disk_digest,
                valid: OnceCell::new(),
            }))
        };

        let reservation = self.budget.restore(metadata.disk_bytes).map_err(|_| {
            ImageError::Verification("restored base disk accounting overflow".into())
        })?;
        let mut image = PreparedImage::new(
            metadata.manifest,
            metadata.architecture,
            path,
            metadata.disk_bytes,
            key.into(),
            reservation,
        );
        image.process = metadata.process.into();
        image.filesystem_uuid = metadata.filesystem_uuid;

        Ok(Entry {
            image,
            used: Instant::now(),
            verification,
        })
    }

    /// Return a verified base without contacting the registry, even after a restart.
    pub(crate) async fn cached(
        &self,
        manifest: &str,
        architecture: &str,
    ) -> ImageResult<Option<PreparedImage>> {
        let key = self.key(manifest, architecture);
        let (image, verification) = {
            let mut entries = self.entries.lock();
            let Some(entry) = entries.get_mut(&key) else {
                return Ok(None);
            };

            // Hold the storage reservation across verification so eviction
            // cannot replace the disk while we read it.
            entry.used = Instant::now();
            (entry.image.clone(), entry.verification.clone())
        };

        let Some(check) = verification else {
            return Ok(Some(image));
        };

        let valid = check
            .valid
            .get_or_try_init(|| self.verify_idle_base(&image, &check.expected))
            .await?;

        Ok(valid.then_some(image))
    }

    /// Check an idle disk before its first use. A damaged disk becomes a cache
    /// miss so the caller can rebuild it from the accepted manifest.
    async fn verify_idle_base(&self, image: &PreparedImage, expected: &str) -> ImageResult<bool> {
        let _permit = self
            .workers
            .permits
            .acquire()
            .await
            .map_err(|_| ImageError::Cancelled)?;

        let key = &image.cache_entry;
        match verify_base_disk(&image.disk_path, image.allocated_bytes, expected).await {
            Ok(()) => return Ok(true),
            Err(error) => {
                tracing::warn!(cache_key = %key, %error, "discarding an invalid idle disk")
            }
        }

        // Keep the storage charge until the next reservation removes the old
        // directory. A rebuild must clear that path before publishing a new disk.
        let mut entries = self.entries.lock();
        if let Some(entry) = entries.remove(key) {
            self.pending_cleanup.lock().push(Staging {
                path: self.root.join("entries").join(key),
                reservations: Vec::new(),
                _evicted_image: Some(entry.image),
            });
        }

        Ok(false)
    }

    /// Shares one preparation per source key while retaining independent caller cancellation.
    pub(super) async fn prepare(
        self: &Arc<Self>,
        manifest: String,
        architecture: String,
        session: RegistrySession,
        progress: Option<watch::Sender<PreparationPhase>>,
    ) -> ImageResult<PreparedImage> {
        let _queue = self
            .waiters
            .clone()
            .try_acquire_owned()
            .map_err(|_| ImageError::Capacity("image preparation queue is full".into()))?;
        let key = self.key(&manifest, &architecture);
        let mut session = Some(session);

        loop {
            if let Some(image) = self.cached(&manifest, &architecture).await? {
                return Ok(image);
            }

            let (job, start, cancelled) = {
                let mut jobs = self.jobs.lock();
                if let Some(job) = jobs.get(&key) {
                    let cancelled = job.cancellation.is_cancelled();
                    if !cancelled {
                        job.waiters.fetch_add(1, Ordering::AcqRel);
                    }

                    (job.clone(), false, cancelled)
                } else {
                    // A preparation may have finished between the lookup and
                    // taking the jobs lock. Retry without holding it across I/O.
                    if self.entries.lock().contains_key(&key) {
                        continue;
                    }

                    let (result, _) = watch::channel(None);
                    let job = Arc::new(Job {
                        result,
                        waiters: AtomicUsize::new(1),
                        cancellation: CancellationToken::new(),
                        progress: watch::channel(PreparationPhase::Downloading).0,
                    });
                    jobs.insert(key.clone(), job.clone());
                    (job, true, false)
                }
            };

            let mut result = job.result.subscribe();
            if cancelled {
                while result.borrow().is_none() {
                    result.changed().await.map_err(|_| ImageError::Cancelled)?;
                }

                continue;
            }

            let _waiter = Waiter {
                cache: Arc::downgrade(self),
                job: job.clone(),
            };

            if start {
                let session = session.take().ok_or_else(|| {
                    ImageError::Preparation("preparation session was already used".into())
                })?;
                let cache = self.clone();
                let key = key.clone();
                let manifest = manifest.clone();
                let architecture = architecture.clone();
                let job = job.clone();

                tokio::spawn(async move {
                    let operation = async {
                        for attempt in 0..3 {
                            let value = cache
                                .build(
                                    &key,
                                    &manifest,
                                    &architecture,
                                    &session,
                                    &job.cancellation,
                                    &job.progress,
                                )
                                .await;

                            if !value.as_ref().is_err_and(|error| error.retryable()) || attempt == 2
                            {
                                return value;
                            }

                            tokio::select! {
                                _ = job.cancellation.cancelled() => return Err(ImageError::Cancelled),
                                _ = tokio::time::sleep(std::time::Duration::from_millis(200 << attempt)) => {}
                            }
                        }

                        Err(ImageError::Cancelled)
                    };

                    tokio::pin!(operation);
                    let value = tokio::select! {
                        value = &mut operation => value,
                        _ = tokio::time::sleep(std::time::Duration::from_secs(cache.configuration.deadline_secs)) => {
                            job.cancellation.cancel();
                            let _ = operation.await;
                            Err(ImageError::Transport("image preparation deadline exceeded".into()))
                        }
                    };

                    cache.jobs.lock().remove(&key);
                    job.result.send_replace(Some(value));
                });
            }

            let mut stages = job.progress.subscribe();

            loop {
                if let Some(progress) = &progress {
                    progress.send_replace(*stages.borrow_and_update());
                }

                let value = result.borrow().clone();
                if let Some(value) = value {
                    return value;
                }

                tokio::select! {
                    result = result.changed() => result.map_err(|_| ImageError::Cancelled)?,
                    result = stages.changed() => result.map_err(|_| ImageError::Cancelled)?,
                }
            }
        }
    }

    /// Keeps file deletion off Tokio threads without allowing another daemon to take over the cache.
    pub(super) async fn reserve(
        self: &Arc<Self>,
        bytes: u64,
    ) -> ImageResult<RuntimeStorageReservation> {
        let cache = self.clone();
        tokio::task::spawn_blocking(move || cache.reserve_after_cleanup(bytes))
            .await
            .map_err(|_| ImageError::Preparation("image storage allocation task failed".into()))?
    }

    /// Restores boot-file charges before new image work can consume their physical space.
    pub(super) fn restore_storage(&self, bytes: u64) -> ImageResult<RuntimeStorageReservation> {
        self.budget
            .restore(bytes)
            .map_err(|error| ImageError::Capacity(error.to_string()))
    }

    /// Measures the shared charge so recovery tests can check cache reclamation.
    #[cfg(all(test, target_os = "linux", feature = "firecracker-tests"))]
    pub(super) fn reserved_bytes(&self) -> u64 {
        self.budget.reserved_bytes()
    }

    /// Recovers only completed writable disks whose durable lease still belongs to a launch.
    pub(super) fn application_lease(&self, id: Uuid, owner: ImageOwner) -> Option<PreparedImage> {
        self.leases.lock().get(&id).and_then(|(record, image)| {
            (record.state == LeaseState::Writable && record.owner == owner).then(|| image.clone())
        })
    }

    /// Remove rejected disks and unfinished builds before another preparation
    /// can publish to the same path. Keep charging storage until removal succeeds.
    fn cleanup_pending_disks(&self) -> ImageResult<()> {
        let mut pending = self.pending_cleanup.lock();
        pending.retain(|staging| match std::fs::remove_dir_all(&staging.path) {
            Ok(()) => false,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => true,
        });

        if !pending.is_empty() {
            return Err(ImageError::Capacity(
                "image files awaiting cleanup still occupy storage".into(),
            ));
        }

        Ok(())
    }

    /// Evict the least recently used unreferenced disks until a new allocation fits.
    fn reserve_after_cleanup(&self, bytes: u64) -> ImageResult<RuntimeStorageReservation> {
        self.cleanup_pending_disks()?;

        loop {
            if let Ok(reservation) = self.budget.reserve(bytes) {
                return Ok(reservation);
            }

            let mut entries = self.entries.lock();
            let key = entries
                .iter()
                .filter(|(_, entry)| !entry.image.is_shared())
                .min_by_key(|(_, entry)| entry.used)
                .map(|(key, _)| key.clone())
                .ok_or_else(|| ImageError::Capacity("local image storage exhausted".into()))?;

            let path = self.root.join("staging").join(Uuid::new_v4().to_string());
            std::fs::rename(self.root.join("entries").join(&key), &path).map_err(cache_io)?;
            let entry = entries.remove(&key).ok_or_else(|| {
                ImageError::Preparation("evicted image disappeared while locked".into())
            })?;
            drop(entries);

            let staging = Staging {
                path,
                reservations: Vec::new(),
                _evicted_image: Some(entry.image),
            };
            if let Err(error) = std::fs::remove_dir_all(&staging.path) {
                self.pending_cleanup.lock().push(staging);
                return Err(cache_io(error));
            }
        }
    }

    /// Cache identities contain filesystem settings and source manifests, never execution secrets.
    fn key(&self, manifest: &str, architecture: &str) -> String {
        let settings = format!(
            "{PREPARATION_FORMAT}:{manifest}:{architecture}:ext4:4096:256:reserved=0:{}:{}:{}:{}:{}",
            self.configuration.disk_headroom_bytes,
            self.configuration.max_disk_bytes,
            self.configuration.max_inodes,
            self.configuration.max_expanded_bytes,
            self.workers.fingerprint
        );
        blake3::hash(settings.as_bytes()).to_hex().to_string()
    }
}

/// Rejects path-like cache identities before using completion markers or local ownership rows.
fn validate_key(key: &str) -> ImageResult<()> {
    if key.len() != 64 || !key.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(ImageError::Verification("invalid image cache key".into()));
    }

    Ok(())
}

/// Reports buffered write errors and syncs artifact metadata before atomic publication.
async fn write_json(path: &Path, value: &impl Serialize) -> ImageResult<()> {
    use tokio::io::AsyncWriteExt;
    let bytes = serde_json::to_vec(value)
        .map_err(|_| ImageError::Preparation("encode image metadata".into()))?;

    let mut options = tokio::fs::OpenOptions::new();
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let mut file = options
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)
        .await
        .map_err(cache_io)?;

    file.write_all(&bytes).await.map_err(cache_io)?;
    file.flush().await.map_err(cache_io)?;
    file.sync_all().await.map_err(cache_io)
}

/// Bounds marker reads before decoding image metadata recovered from disk.
async fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> ImageResult<T> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    options
        .open(path)
        .await
        .map_err(cache_io)?
        .take(2 * MIB + 1)
        .read_to_end(&mut bytes)
        .await
        .map_err(cache_io)?;

    if bytes.len() as u64 > 2 * MIB {
        return Err(ImageError::Limit("cached image metadata".into()));
    }

    serde_json::from_slice(&bytes)
        .map_err(|_| ImageError::Verification("cached image metadata encoding".into()))
}

/// Reject links and unexpected disk sizes before retention or hashing.
async fn open_disk(path: &Path, expected_bytes: u64) -> ImageResult<tokio::fs::File> {
    let mut options = tokio::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(libc::O_NOFOLLOW);
    let file = options.open(path).await.map_err(cache_io)?;
    let metadata = file.metadata().await.map_err(cache_io)?;
    if !metadata.is_file() || metadata.len() != expected_bytes {
        return Err(ImageError::Verification(
            "prepared disk is not a regular file with its reserved size".into(),
        ));
    }

    Ok(file)
}

/// A recovered base must still match the digest recorded when preparation finished.
async fn verify_base_disk(path: &Path, bytes: u64, expected: &str) -> ImageResult<()> {
    if file_digest(path, bytes).await? != expected {
        return Err(ImageError::Verification(
            "prepared disk changed after publication".into(),
        ));
    }

    Ok(())
}

/// Hashes the entire disk before trusting its contents as a copy source.
async fn file_digest(path: &Path, expected_bytes: u64) -> ImageResult<String> {
    use tokio::io::AsyncReadExt;
    let mut file = open_disk(path, expected_bytes).await?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0u8; 1024 * 1024];

    loop {
        let length = file.read(&mut buffer).await.map_err(cache_io)?;
        if length == 0 {
            break;
        }

        digest.update(&buffer[..length]);
    }

    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// Makes rename and cleanup boundaries durable rather than relying on page-cache visibility.
async fn sync_directory(path: &Path) -> ImageResult<()> {
    tokio::fs::File::open(path)
        .await
        .map_err(cache_io)?
        .sync_all()
        .await
        .map_err(cache_io)
}

/// Reports preparation I/O without exposing credentials or raw image configuration.
fn cache_io(error: std::io::Error) -> ImageError {
    ImageError::storage(error, "image cache filesystem operation")
}

#[cfg(test)]
mod tests;
