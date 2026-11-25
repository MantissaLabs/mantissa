//! Shared ownership of the state database across recoverable Redb handles.

use parking_lot::{RwLock, RwLockReadGuard};
use redb::{
    AccessGuard, BackendError, CommitError, Cursor, DatabaseError, Key, Range, ReadableDatabase,
    ReadableTable, ReadableTableMetadata, StorageBackend, StorageError, Table, TableDefinition,
    TableError, TableStats, TransactionError, Value,
};
use std::borrow::Borrow;
use std::fs::OpenOptions;
use std::io;
use std::ops::{Bound, RangeBounds};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tracing::{info, warn};

const INITIAL_RECOVERY_RETRY_DELAY: Duration = Duration::from_millis(100);
const MAX_RECOVERY_RETRY_DELAY: Duration = Duration::from_secs(5);

/// Keeps every state-store user attached to the same recoverable database owner.
/// Transactions borrow this owner so recovery cannot reopen a file still in use.
pub struct Database {
    file_path: Option<std::path::PathBuf>,
    state: Arc<RwLock<DatabaseState>>,
    recovery: Arc<RecoveryState>,
    open_handle: Arc<DatabaseHandleOpener>,
}

type DatabaseHandleOpener = dyn Fn(bool) -> Result<redb::Database, DatabaseError> + Send + Sync;

struct DatabaseState {
    handle: Option<redb::Database>,
    handle_generation: u64,
    retry_at: Option<Instant>,
    recovery_attempts: u32,
    last_error: Option<String>,
}

struct RecoveryState {
    // Odd generations require recovery. Even generations identify a healthy reopened handle.
    generation: AtomicU64,
    worker_running: AtomicBool,
    worker_finished: Notify,
}

impl RecoveryState {
    /// Invalidates all domain indexes and cached views when the shared handle becomes unsafe.
    fn mark_handle_invalid(&self) {
        let _ = self
            .generation
            .try_update(Ordering::AcqRel, Ordering::Acquire, |generation| {
                generation.is_multiple_of(2).then_some(generation + 1)
            });
    }
}

impl Database {
    /// Opens or creates the state file and retains its path for later in-process recovery.
    pub fn create(path: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.as_ref())?;

        Self::open_file(path.as_ref(), true)
    }

    /// Opens an existing state file without creating a replacement if it disappears.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, DatabaseError> {
        Self::open_file(path.as_ref(), false)
    }

    /// Recreates file backends with the same database owner after Redb invalidates a handle.
    fn open_file(path: &Path, allow_empty: bool) -> Result<Self, DatabaseError> {
        let path = std::fs::canonicalize(path)?;
        let backend_path = path.clone();
        let mut database = Self::open_with_backend(
            move || {
                let file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(&backend_path)?;
                redb::backends::FileBackend::new(file)
            },
            None,
            allow_empty,
        )?;
        database.file_path = Some(path);

        Ok(database)
    }

    /// Identifies file-backed stores so bootstrap can place related state alongside the database.
    pub fn file_path(&self) -> Option<&Path> {
        self.file_path.as_deref()
    }

    /// Opens a repeatable backend factory for embedded stores and storage-failure tests.
    /// Each factory call must reconnect to the same stored bytes, with no old handle retained.
    pub fn with_backend_factory<B, F>(factory: F, cache_bytes: usize) -> Result<Self, DatabaseError>
    where
        B: StorageBackend,
        F: Fn() -> Result<B, DatabaseError> + Send + Sync + 'static,
    {
        Self::open_with_backend(factory, Some(cache_bytes), true)
    }

    /// Builds the initial handle and the identical opener used by coordinated recovery.
    fn open_with_backend<B, F>(
        factory: F,
        cache_bytes: Option<usize>,
        allow_empty: bool,
    ) -> Result<Self, DatabaseError>
    where
        B: StorageBackend,
        F: Fn() -> Result<B, DatabaseError> + Send + Sync + 'static,
    {
        let recovery = Arc::new(RecoveryState {
            generation: AtomicU64::new(2),
            worker_running: AtomicBool::new(false),
            worker_finished: Notify::new(),
        });
        let backend_recovery = recovery.clone();
        let open_handle = Arc::new(move |allow_empty: bool| {
            let backend = RecoveryBackend {
                inner: factory()?,
                recovery: backend_recovery.clone(),
            };
            if !allow_empty && backend.len()? == 0 {
                return Err(StorageError::Corrupted(
                    "state database is empty; refusing to replace its previous contents"
                        .to_string(),
                )
                .into());
            }

            let mut builder = redb::Database::builder();
            if let Some(bytes) = cache_bytes {
                builder.set_cache_size(bytes);
            }

            builder.create_with_backend(backend)
        });
        let database = open_handle(allow_empty)?;

        Ok(Self {
            file_path: None,
            state: Arc::new(RwLock::new(DatabaseState {
                handle: Some(database),
                handle_generation: 2,
                retry_at: None,
                recovery_attempts: 0,
                last_error: None,
            })),
            recovery,
            open_handle,
        })
    }

    /// Returns the shared failure/reopen generation so every domain can invalidate its caches.
    pub fn generation(&self) -> u64 {
        self.recovery.generation.load(Ordering::Acquire)
    }

    /// Prevents cached indexes from being served while their database needs recovery.
    pub fn recovery_required(&self) -> bool {
        !self.generation().is_multiple_of(2)
    }

    /// Borrows one healthy handle, attempting recovery only when no transaction still uses it.
    fn borrow_handle(&self) -> Result<RwLockReadGuard<'_, DatabaseState>, TransactionError> {
        let state = self.state.try_read().ok_or_else(database_unavailable_error)?;
        if !self.recovery_required() {
            return Ok(state);
        }
        drop(state);

        self.start_recovery_worker()?;
        Err(database_unavailable_error())
    }

    /// Opens a read on recovered state without replaying the operation that previously failed.
    pub fn begin_read(&self) -> Result<ReadTransaction<'_>, TransactionError> {
        let handle_guard = self.borrow_handle()?;
        let database = handle_guard
            .handle
            .as_ref()
            .ok_or_else(database_unavailable_error)?;
        let inner = database.begin_read().inspect_err(|error| {
            self.handle_transaction_error(error);
        })?;

        Ok(ReadTransaction { inner, handle_guard })
    }

    /// Opens a write while keeping the handle borrowed until commit or rollback finishes.
    pub fn begin_write(&self) -> Result<WriteTransaction<'_>, TransactionError> {
        let handle_guard = self.borrow_handle()?;
        let database = handle_guard
            .handle
            .as_ref()
            .ok_or_else(database_unavailable_error)?;
        let inner = database.begin_write().inspect_err(|error| {
            self.handle_transaction_error(error);
        })?;

        Ok(WriteTransaction {
            inner,
            _handle_guard: handle_guard,
            recovery: &self.recovery,
        })
    }

    /// Marks invalid Redb handles for recovery when opening a transaction fails.
    fn handle_transaction_error(&self, error: &TransactionError) {
        if matches!(
            error,
            TransactionError::Storage(
                StorageError::Io(_)
                    | StorageError::PreviousIo
                    | StorageError::DatabaseClosed
                    | StorageError::LockPoisoned(_)
                    | StorageError::Corrupted(_)
            )
        ) {
            self.recovery.mark_handle_invalid();
        }
    }

    /// Waits for one coordinated reopen without blocking the async executor or replaying writes.
    /// Busy transactions and recovery backoff return an error for a later controller pass.
    pub async fn recover(&self) -> Result<(), TransactionError> {
        if !self.recovery_required() && !self.recovery.worker_running.load(Ordering::Acquire) {
            return Ok(());
        }

        let worker_finished = self.recovery.worker_finished.notified();
        tokio::pin!(worker_finished);
        worker_finished.as_mut().enable();
        self.start_recovery_worker()?;

        if self.recovery.worker_running.load(Ordering::Acquire) {
            worker_finished.await;
        }
        if self.recovery_required() {
            let state = self.state.try_read().ok_or_else(database_unavailable_error)?;
            return Err(match &state.last_error {
                Some(error) => StorageError::Io(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    format!("state database recovery failed: {error}"),
                ))
                .into(),
                None => database_unavailable_error(),
            });
        }

        Ok(())
    }

    /// Starts one recovery worker after transactions finish, preserving backoff across repeated faults.
    fn start_recovery_worker(&self) -> Result<(), TransactionError> {
        if self.recovery.worker_running.load(Ordering::Acquire) {
            return Ok(());
        }
        let mut state = self.state.try_write().ok_or_else(database_unavailable_error)?;
        if self.recovery.worker_running.load(Ordering::Acquire) || !self.recovery_required() {
            return Ok(());
        }
        if let Some(deadline) = state.retry_at {
            let now = Instant::now();
            if now < deadline {
                return Err(database_unavailable_error());
            }
            if now.duration_since(deadline) >= MAX_RECOVERY_RETRY_DELAY {
                state.recovery_attempts = 0;
            }
        }

        // A successful reopen or occasional successful commit must not remove the cooldown.
        // Reset backoff only after a quiet period without recovery attempts.
        let delay = INITIAL_RECOVERY_RETRY_DELAY
            .saturating_mul(1_u32 << state.recovery_attempts.min(6))
            .min(MAX_RECOVERY_RETRY_DELAY);
        state.recovery_attempts = state.recovery_attempts.saturating_add(1);
        state.retry_at = Some(Instant::now() + delay);

        self.recovery.worker_running.store(true, Ordering::Release);
        let completion = RecoveryCompletionGuard(self.recovery.clone());
        let state = self.state.clone();
        let open_handle = self.open_handle.clone();
        let recovery = self.recovery.clone();
        std::thread::Builder::new()
            .name("mantissa-state-recovery".to_string())
            .spawn(move || {
                let _completion = completion;
                Self::reopen_handle(state, recovery, open_handle, delay);
            })
            .map_err(StorageError::Io)?;

        Ok(())
    }

    /// Drops the old handle and reopens its file without blocking controller threads.
    /// Worker references must drop before callers are told recovery finished. Otherwise,
    /// an immediate drop and reopen of the owner could still find the file locked.
    fn reopen_handle(
        state: Arc<RwLock<DatabaseState>>,
        recovery: Arc<RecoveryState>,
        open_handle: Arc<DatabaseHandleOpener>,
        delay: Duration,
    ) {
        let mut state = state.write();
        drop(state.handle.take());

        match open_handle(false) {
            Ok(database) => {
                state.handle = Some(database);
                state.handle_generation = recovery.generation.fetch_add(1, Ordering::AcqRel) + 1;
                state.last_error = None;
                info!(target: "store", generation = state.handle_generation, "recovered state database without restarting the daemon");
            }
            Err(error) => {
                state.last_error = Some(error.to_string());
                warn!(target: "store", retry_after_ms = delay.as_millis(), %error, "state database recovery failed; later operations will retry after backoff");
            }
        }
        state.retry_at = Some(Instant::now() + delay);
    }
}

/// Notifies waiting operations after the worker releases its database references.
struct RecoveryCompletionGuard(Arc<RecoveryState>);

impl Drop for RecoveryCompletionGuard {
    /// Releases waiting operations even if opening panics or the recovery worker cannot start.
    fn drop(&mut self) {
        self.0.worker_running.store(false, Ordering::Release);
        self.0.worker_finished.notify_waiters();
    }
}

/// Reports temporary unavailability without waiting on the controller's executor thread.
fn database_unavailable_error() -> TransactionError {
    StorageError::Io(io::Error::new(
        io::ErrorKind::WouldBlock,
        "state database recovery is pending; retry after active transactions finish or recovery backoff expires",
    ))
    .into()
}

/// Keeps the handle borrowed until this transaction and its tables are dropped.
pub struct ReadTransaction<'a> {
    inner: redb::ReadTransaction,
    handle_guard: RwLockReadGuard<'a, DatabaseState>,
}

impl ReadTransaction<'_> {
    /// Identifies the database handle whose durable snapshot is being read.
    pub fn database_generation(&self) -> u64 {
        self.handle_guard.handle_generation
    }

    /// Borrows a table so its pages and iterators cannot outlive the borrowed database handle.
    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<K, V>,
    ) -> Result<ReadTable<'_, K, V>, TableError> {
        Ok(ReadTable {
            inner: self.inner.open_table(definition)?,
            _transaction: std::marker::PhantomData,
        })
    }
}

/// Restricts Redb's owned read-table API to the lifetime of its borrowed database handle.
pub struct ReadTable<'a, K: Key + 'static, V: Value + 'static> {
    inner: redb::ReadOnlyTable<K, V>,
    _transaction: std::marker::PhantomData<&'a ReadTransaction<'a>>,
}

impl<K: Key + 'static, V: Value + 'static> ReadableTableMetadata for ReadTable<'_, K, V> {
    /// Reads table statistics while its database handle remains borrowed.
    fn stats(&self) -> redb::Result<TableStats> {
        self.inner.stats()
    }

    /// Counts stored rows without allowing the table to escape recovery coordination.
    fn len(&self) -> redb::Result<u64> {
        self.inner.len()
    }
}

impl<K: Key + 'static, V: Value + 'static> ReadableTable<K, V> for ReadTable<'_, K, V> {
    /// Borrows a row only while its table and borrowed database handle remain alive.
    fn get<'a>(
        &self,
        key: impl Borrow<K::SelfType<'a>>,
    ) -> redb::Result<Option<AccessGuard<'_, V>>> {
        ReadableTable::get(&self.inner, key)
    }

    /// Keeps range iterators within the transaction that prevents reopening their file.
    fn range<'a, KR>(&self, range: impl RangeBounds<KR> + 'a) -> redb::Result<Range<'_, K, V>>
    where
        KR: Borrow<K::SelfType<'a>> + 'a,
    {
        ReadableTable::range(&self.inner, range)
    }

    /// Borrows the first row without exposing Redb's owned page guards.
    fn first(&self) -> redb::Result<Option<(AccessGuard<'_, K>, AccessGuard<'_, V>)>> {
        self.inner.first()
    }

    /// Borrows the last row without exposing Redb's owned page guards.
    fn last(&self) -> redb::Result<Option<(AccessGuard<'_, K>, AccessGuard<'_, V>)>> {
        self.inner.last()
    }

    /// Borrows forward cursors while the table keeps its database handle alive.
    fn lower_bound<'a>(
        &self,
        bound: Bound<impl Borrow<K::SelfType<'a>>>,
    ) -> redb::Result<Cursor<'_, K, V>> {
        self.inner.lower_bound(bound)
    }

    /// Borrows backward cursors while the table keeps its database handle alive.
    fn upper_bound<'a>(
        &self,
        bound: Bound<impl Borrow<K::SelfType<'a>>>,
    ) -> redb::Result<Cursor<'_, K, V>> {
        self.inner.upper_bound(bound)
    }
}

/// Holds recovery off until Redb has committed or rolled back this transaction.
pub struct WriteTransaction<'a> {
    inner: redb::WriteTransaction,
    _handle_guard: RwLockReadGuard<'a, DatabaseState>,
    recovery: &'a RecoveryState,
}

/// Requests recovery unless Redb confirms its handle can be reused after commit.
struct CommitRecoveryGuard<'a> {
    recovery: &'a RecoveryState,
    handle_reusable: bool,
}

impl Drop for CommitRecoveryGuard<'_> {
    /// Invalidates the shared handle after a storage failure or an interrupted Redb commit.
    fn drop(&mut self) {
        if !self.handle_reusable {
            self.recovery.mark_handle_invalid();
        }
    }
}

impl WriteTransaction<'_> {
    /// Borrows a mutable table while the transaction retains its shared database handle.
    pub fn open_table<K: Key + 'static, V: Value + 'static>(
        &self,
        definition: TableDefinition<K, V>,
    ) -> Result<Table<'_, K, V>, TableError> {
        self.inner.open_table(definition)
    }

    /// Drops a derived table so it can be rebuilt from primary rows in this transaction.
    pub(crate) fn delete_table(&self, table: impl redb::TableHandle) -> Result<bool, TableError> {
        self.inner.delete_table(table)
    }

    /// Preserves the commit outcome and requests recovery only when Redb invalidates its handle.
    /// TransactionPoisoned means rollback succeeded, so subsequent transactions remain allowed.
    pub fn commit(self) -> Result<(), CommitError> {
        let mut recovery_guard = CommitRecoveryGuard {
            recovery: self.recovery,
            handle_reusable: false,
        };
        let result = self.inner.commit();
        recovery_guard.handle_reusable =
            matches!(&result, Ok(()) | Err(CommitError::TransactionPoisoned));

        result
    }
}

/// Detects I/O faults even when a table scan fails before it reaches commit.
struct RecoveryBackend<B> {
    inner: B,
    recovery: Arc<RecoveryState>,
}

impl<B: std::fmt::Debug> std::fmt::Debug for RecoveryBackend<B> {
    /// Shows the underlying backend without exposing or locking recovery coordination.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_tuple("RecoveryBackend")
            .field(&self.inner)
            .finish()
    }
}

impl<B> RecoveryBackend<B> {
    /// Invalidates the shared handle when a storage operation reports an I/O failure.
    fn invalidate_on_io_error<T>(&self, result: io::Result<T>) -> io::Result<T> {
        if result.is_err() {
            self.recovery.mark_handle_invalid();
        }

        result
    }
}

impl<B: StorageBackend> StorageBackend for RecoveryBackend<B> {
    /// Detects failures while reading the current file length.
    fn len(&self) -> io::Result<u64> {
        self.invalidate_on_io_error(self.inner.len())
    }

    /// Detects read failures before a cached page could hide them from another domain.
    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.invalidate_on_io_error(self.inner.read(offset, out))
    }

    /// Detects failed file growth or truncation before another transaction uses the handle.
    fn set_len(&self, len: u64) -> io::Result<()> {
        self.invalidate_on_io_error(self.inner.set_len(len))
    }

    /// Detects failed durability synchronization even when commit's outcome is uncertain.
    fn sync_data(&self) -> io::Result<()> {
        self.invalidate_on_io_error(self.inner.sync_data())
    }

    /// Detects failed writes that may have invalidated Redb's cached pages.
    fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
        self.invalidate_on_io_error(self.inner.write(offset, data))
    }

    /// Releases backend locks after transactions drain and the old handle is dropped.
    fn close(&self) -> io::Result<()> {
        self.invalidate_on_io_error(self.inner.close())
    }

    /// Preserves Redb's exclusive file-lock protocol through the observer.
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.inner.try_lock_range(start, end)
    }

    /// Preserves Redb's shared file-lock protocol through the observer.
    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        self.inner.try_lock_shared_range(start, end)
    }

    /// Forwards exclusive lock acquisition without changing backend support detection.
    fn lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.lock_range(start, end)
    }

    /// Forwards shared lock acquisition without changing backend support detection.
    fn lock_shared_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.lock_shared_range(start, end)
    }

    /// Releases exactly the byte range Redb previously locked.
    fn unlock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<(), BackendError> {
        self.inner.unlock_range(start, end)
    }

    /// Preserves detection of conflicting file locks during open and recovery.
    fn query_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.inner.query_lock_range(start, end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use redb::backends::InMemoryBackend;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use std::sync::mpsc::{self, Receiver, Sender};

    const VALUES: TableDefinition<u64, u64> = TableDefinition::new("values");

    #[derive(Debug, Default)]
    struct BackendFaults {
        fail_sync: AtomicBool,
        fail_reads: AtomicBool,
        fail_open: AtomicBool,
        open_attempts: AtomicUsize,
        pause_next_open: AtomicBool,
    }

    #[derive(Debug)]
    struct FaultInjectingBackend {
        bytes: Arc<InMemoryBackend>,
        faults: Arc<BackendFaults>,
    }

    impl StorageBackend for FaultInjectingBackend {
        /// Retains the same bytes across successive Redb handles.
        fn len(&self) -> io::Result<u64> {
            self.bytes.len()
        }

        /// Injects a persistent read failure until the fixture clears it.
        fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
            if self.faults.fail_reads.load(Ordering::Acquire) {
                return Err(io::Error::other("injected read failure"));
            }

            self.bytes.read(offset, out)
        }

        /// Allows normal database allocation around the injected faults.
        fn set_len(&self, len: u64) -> io::Result<()> {
            self.bytes.set_len(len)
        }

        /// Injects the commit durability failure that requires a new Redb handle.
        fn sync_data(&self) -> io::Result<()> {
            if self.faults.fail_sync.load(Ordering::Acquire) {
                return Err(io::Error::other("injected commit sync failure"));
            }

            self.bytes.sync_data()
        }

        /// Keeps failed-commit bytes available for Redb to resolve during reopening.
        fn write(&self, offset: u64, data: &[u8]) -> io::Result<()> {
            self.bytes.write(offset, data)
        }
    }

    struct RecoveryTestFixture {
        database: Arc<Database>,
        faults: Arc<BackendFaults>,
        reopen_started: Receiver<()>,
        resume_reopen: Sender<()>,
    }

    impl RecoveryTestFixture {
        /// Opens durable fixture bytes through repeatable, controllably failing backends.
        fn new() -> Self {
            let bytes = Arc::new(InMemoryBackend::default());
            let faults = Arc::new(BackendFaults::default());
            let (notify_reopen_started, reopen_started) = mpsc::channel();
            let (resume_reopen, wait_for_resume) = mpsc::channel();
            let wait_for_resume = parking_lot::Mutex::new(wait_for_resume);
            let backend_faults = faults.clone();
            let database = Database::with_backend_factory(
                move || {
                    backend_faults.open_attempts.fetch_add(1, Ordering::AcqRel);
                    if backend_faults.pause_next_open.swap(false, Ordering::AcqRel) {
                        notify_reopen_started.send(()).map_err(io::Error::other)?;
                        wait_for_resume
                            .lock()
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(io::Error::other)?;
                    }
                    if backend_faults.fail_open.load(Ordering::Acquire) {
                        return Err(io::Error::other("injected reopen failure").into());
                    }

                    Ok(FaultInjectingBackend {
                        bytes: bytes.clone(),
                        faults: backend_faults.clone(),
                    })
                },
                0,
            )
            .unwrap();
            write_value(&database, 1, 10);

            Self {
                database: Arc::new(database),
                faults,
                reopen_started,
                resume_reopen,
            }
        }

        /// Leaves the handle requiring recovery while making the storage fault transient.
        fn inject_commit_failure(&self) {
            let write = self.database.begin_write().unwrap();
            {
                let mut values = write.open_table(VALUES).unwrap();
                values.insert(2, 20).unwrap();
            }
            self.faults.fail_sync.store(true, Ordering::Release);
            let result = write.commit();
            self.faults.fail_sync.store(false, Ordering::Release);

            assert!(matches!(result, Err(CommitError::Storage(_))));
            assert!(self.database.recovery_required());
        }

        /// Advances only the fixture's recovery deadline, avoiding timing-dependent sleeps.
        fn allow_recovery_retry(&self) {
            self.database.state.write().retry_at = Some(Instant::now());
        }

        /// Keeps retry probes inside the cooldown even if the test thread is descheduled.
        fn delay_recovery_retry(&self) {
            let mut state = self.database.state.write();
            assert!(state.retry_at.is_some());
            state.retry_at = Some(Instant::now() + Duration::from_secs(60));
        }
    }

    /// Saves one fixture value through the same shared database API as production stores.
    fn write_value(database: &Database, key: u64, value: u64) {
        let write = database.begin_write().unwrap();
        {
            let mut values = write.open_table(VALUES).unwrap();
            values.insert(key, value).unwrap();
        }
        write.commit().unwrap();
    }

    /// Copies a value out before the table and transaction release their borrowed database handle.
    fn read_value(database: &Database, key: u64) -> Option<u64> {
        let read = database.begin_read().unwrap();
        let values = read.open_table(VALUES).unwrap();
        values.get(key).unwrap().map(|value| value.value())
    }

    /// A transient sync fault must recover reads and writes through the existing database owner.
    #[tokio::test]
    async fn transient_commit_failure_recovers_without_replacing_database_owner() {
        let fixture = RecoveryTestFixture::new();
        let generation = fixture.database.generation();

        fixture.inject_commit_failure();

        assert!(fixture.database.generation() > generation);
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert!(!fixture.database.recovery_required());
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);

        // Recovery may choose either complete outcome of the uncertain commit.
        // Observe it before writing again instead of replaying that transaction.
        let recovered = read_value(&fixture.database, 2);
        assert!(recovered.is_none() || recovered == Some(20));
        write_value(&fixture.database, 3, 30);
        assert_eq!(read_value(&fixture.database, 3), Some(30));
        assert_eq!(read_value(&fixture.database, 2), recovered);
    }

    /// Recovery returns promptly until existing snapshots release the old database handle.
    #[tokio::test]
    async fn recovery_waits_for_active_transactions_without_blocking_callers() {
        let fixture = RecoveryTestFixture::new();
        let read = fixture.database.begin_read().unwrap();
        let values = read.open_table(VALUES).unwrap();
        let value = values.get(1).unwrap().unwrap();

        fixture.inject_commit_failure();

        assert!(fixture.database.begin_read().is_err());
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 1);
        assert_eq!(value.value(), 10);
        drop(value);
        drop(values);
        drop(read);

        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);
    }

    /// Persistent failures must rate-limit attempts and remain recoverable after storage returns.
    #[tokio::test]
    async fn persistent_reopen_failure_backs_off_and_later_recovers() {
        let fixture = RecoveryTestFixture::new();
        fixture.inject_commit_failure();
        fixture.faults.fail_open.store(true, Ordering::Release);

        let error = fixture.database.recover().await.err().unwrap();
        assert!(error.to_string().contains("injected reopen failure"));
        fixture.delay_recovery_retry();
        for _ in 0..100 {
            assert!(fixture.database.begin_read().is_err());
        }
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);

        fixture.allow_recovery_retry();
        assert!(fixture.database.recover().await.is_err());
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 3);
        assert_eq!(fixture.database.state.read().recovery_attempts, 2);

        fixture.faults.fail_open.store(false, Ordering::Release);
        fixture.allow_recovery_retry();
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        write_value(&fixture.database, 3, 30);
        assert_eq!(read_value(&fixture.database, 3), Some(30));
    }

    /// Recurring faults retain backoff across successful writes until recovery attempts stop.
    #[tokio::test]
    async fn repeated_commit_failures_keep_backoff_despite_successful_commits() {
        let fixture = RecoveryTestFixture::new();
        fixture.inject_commit_failure();
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        fixture.inject_commit_failure();
        fixture.delay_recovery_retry();

        for _ in 0..100 {
            assert!(fixture.database.begin_read().is_err());
        }
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);

        fixture.allow_recovery_retry();
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(fixture.database.state.read().recovery_attempts, 2);
        write_value(&fixture.database, 3, 30);
        fixture.inject_commit_failure();

        assert!(fixture.database.begin_read().is_err());
        fixture.allow_recovery_retry();
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 3), Some(30));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 4);
        assert_eq!(fixture.database.state.read().recovery_attempts, 3);

        fixture.inject_commit_failure();
        fixture.database.state.write().retry_at =
            Some(Instant::now() - MAX_RECOVERY_RETRY_DELAY - INITIAL_RECOVERY_RETRY_DELAY);
        fixture.database.recover().await.unwrap();
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 5);
        assert_eq!(fixture.database.state.read().recovery_attempts, 1);
    }

    /// Concurrent controllers must share one opener and receive prompt unavailability meanwhile.
    #[tokio::test]
    async fn concurrent_callers_share_one_recovery_attempt() {
        let fixture = RecoveryTestFixture::new();
        fixture.inject_commit_failure();
        fixture.faults.pause_next_open.store(true, Ordering::Release);
        assert!(fixture.database.begin_read().is_err());
        fixture
            .reopen_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();

        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| assert!(fixture.database.begin_read().is_err()));
            }
        });
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);

        fixture.resume_reopen.send(()).unwrap();
        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);
    }

    /// Cancelling an awaiting controller must leave recovery worker_running and the executor available.
    #[tokio::test]
    async fn cancelled_wait_does_not_cancel_background_recovery() {
        let fixture = RecoveryTestFixture::new();
        fixture.inject_commit_failure();
        fixture.faults.pause_next_open.store(true, Ordering::Release);
        let mut recovery = Box::pin(fixture.database.recover());
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());

        assert!(std::future::Future::poll(recovery.as_mut(), &mut context).is_pending());
        fixture
            .reopen_started
            .recv_timeout(Duration::from_secs(5))
            .unwrap();
        drop(recovery);

        let unrelated = tokio::spawn(async { 42 }).await.unwrap();
        assert_eq!(unrelated, 42);
        assert!(fixture.database.begin_read().is_err());
        fixture.resume_reopen.send(()).unwrap();
        fixture.database.recover().await.unwrap();

        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);
    }

    /// Read faults also invalidate Redb's handle and recover after their transaction drains.
    #[tokio::test]
    async fn read_failure_recovers_through_the_same_database_owner() {
        let fixture = RecoveryTestFixture::new();
        let write = fixture.database.begin_write().unwrap();
        {
            let mut values = write.open_table(VALUES).unwrap();
            for key in 2..=4096 {
                values.insert(key, key * 10).unwrap();
            }
        }
        write.commit().unwrap();
        let read = fixture.database.begin_read().unwrap();
        let values = read.open_table(VALUES).unwrap();
        fixture.faults.fail_reads.store(true, Ordering::Release);

        assert!(values.get(4096).is_err());
        assert!(fixture.database.recovery_required());
        drop(values);
        drop(read);
        fixture.faults.fail_reads.store(false, Ordering::Release);

        fixture.database.recover().await.unwrap();
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 2);
    }

    /// A rolled-back poisoned transaction must leave its database usable without reopening.
    #[test]
    fn poisoned_transaction_rolls_back_without_reopening() {
        let fixture = RecoveryTestFixture::new();
        let generation = fixture.database.generation();
        let write = fixture.database.begin_write().unwrap();
        {
            let mut values = write.open_table(VALUES).unwrap();
            values.insert(2, 20).unwrap();
            values.insert(3, 30).unwrap();

            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                values
                    .retain(|key, _| {
                        assert_ne!(key, 2, "injected mutation panic");
                        key != 1
                    })
                    .unwrap();
            }));
            assert!(panic.is_err());
        }
        assert!(matches!(
            write.commit(),
            Err(CommitError::TransactionPoisoned)
        ));

        assert!(!fixture.database.recovery_required());
        assert_eq!(fixture.database.generation(), generation);
        assert_eq!(read_value(&fixture.database, 1), Some(10));
        assert_eq!(read_value(&fixture.database, 2), None);
        assert_eq!(read_value(&fixture.database, 3), None);
        write_value(&fixture.database, 3, 30);
        assert_eq!(read_value(&fixture.database, 3), Some(30));
        assert_eq!(fixture.faults.open_attempts.load(Ordering::Acquire), 1);
    }

    /// File recovery must release Redb's actual file lock and preserve existing rows.
    #[tokio::test]
    async fn file_recovery_reopens_the_existing_database() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.redb");
        let database = Database::create(&path).unwrap();
        write_value(&database, 1, 10);

        database.recovery.mark_handle_invalid();
        database.recover().await.unwrap();

        assert_eq!(read_value(&database, 1), Some(10));
        write_value(&database, 2, 20);
        drop(database);

        let reopened = Database::open(path).unwrap();
        assert_eq!(read_value(&reopened, 2), Some(20));
    }

    /// Recovery must never initialize an empty replacement backend as a fresh state database.
    #[tokio::test]
    async fn empty_recovery_backend_is_rejected_without_erasing_state() {
        let bytes = Arc::new(InMemoryBackend::default());
        let empty = Arc::new(InMemoryBackend::default());
        let use_empty = Arc::new(AtomicBool::new(false));
        let backend_original = bytes.clone();
        let backend_empty = empty.clone();
        let backend_selection = use_empty.clone();
        let database = Database::with_backend_factory(
            move || {
                Ok(FaultInjectingBackend {
                    bytes: if backend_selection.load(Ordering::Acquire) {
                        backend_empty.clone()
                    } else {
                        backend_original.clone()
                    },
                    faults: Arc::default(),
                })
            },
            0,
        )
        .unwrap();
        write_value(&database, 1, 10);

        use_empty.store(true, Ordering::Release);
        database.recovery.mark_handle_invalid();
        assert!(database.recover().await.is_err());
        assert_eq!(empty.len().unwrap(), 0);

        use_empty.store(false, Ordering::Release);
        database.state.write().retry_at = Some(Instant::now());
        database.recover().await.unwrap();
        assert_eq!(read_value(&database, 1), Some(10));
    }
}
