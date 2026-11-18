use std::io;
use std::sync::Arc;

use mantissa_guest::model::{LogEntry, MAX_LOG_BYTES, Output};
use mantissa_store::database::Database;
use redb::{ReadableTable, ReadableTableMetadata, TableDefinition};
use tokio::sync::Semaphore;
use uuid::Uuid;

use super::INSTANCES;
use crate::store::tx::{into_io, with_read_tx, with_write_tx};

pub(crate) const MAX_LOG_CHUNKS: usize = 4096;
const EXTRA_HISTORIES: u64 = 64;
const MAX_STORE_OPERATIONS: usize = 32;

type ArchiveRow<'a> = (&'a str, u64, u64, u64, u64, u64, bool, i64);
type ChunkRow<'a> = (u64, u64, bool, &'a [u8]);
const ARCHIVES: TableDefinition<[u8; 16], ArchiveRow<'static>> =
    TableDefinition::new("firecracker_log_archives_local");
const NAMES: TableDefinition<&str, [u8; 16]> = TableDefinition::new("firecracker_log_names_local");
const CHUNKS: TableDefinition<([u8; 16], u64), ChunkRow<'static>> =
    TableDefinition::new("firecracker_log_chunks_local");

/// Local history outlives the VMM and its ownership record without entering peer sync.
#[derive(Clone)]
pub(crate) struct RuntimeLogStore {
    db: Arc<Database>,
    max_histories: u64,
    operations: Arc<Semaphore>,
}

struct Archive {
    name: String,
    generation: u64,
    cursor: u64,
    first: u64,
    next: u64,
    bytes: u64,
    truncated: bool,
    updated: i64,
}

/// One host snapshot with the cursor needed to continue reading the same boot.
#[derive(Default)]
pub(crate) struct LogHistory {
    pub(crate) generation: u64,
    pub(crate) cursor: u64,
    pub(crate) truncated: bool,
    pub(crate) chunks: Vec<LogChunk>,
}

/// Pipe data kept with its boot so partial lines cannot join across restarts.
pub(crate) struct LogChunk {
    pub(crate) generation: u64,
    pub(crate) output: Output,
    pub(crate) timestamp_nanos: u64,
    pub(crate) bytes: Vec<u8>,
}

impl Archive {
    /// Copies the metadata so it can be changed within the same write transaction.
    fn from_row(row: ArchiveRow<'_>) -> Self {
        let (name, generation, cursor, first, next, bytes, truncated, updated) = row;

        Self {
            name: name.to_owned(),
            generation,
            cursor,
            first,
            next,
            bytes,
            truncated,
            updated,
        }
    }

    /// Saves the guest checkpoint and host eviction position together.
    fn row(&self) -> ArchiveRow<'_> {
        (
            &self.name,
            self.generation,
            self.cursor,
            self.first,
            self.next,
            self.bytes,
            self.truncated,
            self.updated,
        )
    }
}

impl RuntimeLogStore {
    /// Opens local tables before log readers or collectors can take a snapshot.
    pub(super) fn new(db: Arc<Database>, max_instances: u32) -> io::Result<Self> {
        with_write_tx(&db, |tx| {
            tx.open_table(ARCHIVES).map_err(into_io)?;
            tx.open_table(NAMES).map_err(into_io)?;
            tx.open_table(CHUNKS).map_err(into_io)?;

            Ok(())
        })?;

        Ok(Self {
            db,
            max_histories: u64::from(max_instances) + EXTRA_HISTORIES,
            operations: Arc::new(Semaphore::new(MAX_STORE_OPERATIONS)),
        })
    }

    /// Retains admission until blocking storage work returns, even if its caller disconnects.
    pub(crate) async fn run<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Self) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let permit = self
            .operations
            .clone()
            .try_acquire_owned()
            .map_err(into_io)?;
        let store = self.clone();

        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            operation(store)
        })
        .await
        .map_err(into_io)?
    }

    /// Resumes collection only from a checkpoint saved for this exact boot.
    pub(crate) fn cursor(&self, launch: Uuid, generation: u64) -> io::Result<u64> {
        with_read_tx(&self.db, |tx| {
            let archives = tx.open_table(ARCHIVES).map_err(into_io)?;
            let archive = archives.get(*launch.as_bytes()).map_err(into_io)?;

            Ok(archive.map_or(0, |row| {
                let (_, saved_generation, cursor, ..) = row.value();
                if saved_generation == generation {
                    cursor
                } else {
                    0
                }
            }))
        })
    }

    /// Appends only new output and commits its cursor and eviction atomically.
    /// A slow collector cannot roll back a newer checkpoint or restore a removed launch.
    pub(crate) fn append(
        &self,
        launch: Uuid,
        name: &str,
        generation: u64,
        entries: &[LogEntry],
    ) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }

        let id = *launch.as_bytes();
        with_write_tx(&self.db, |tx| {
            let owners = tx.open_table(INSTANCES).map_err(into_io)?;
            let Some(owner) = owners.get(id).map_err(into_io)? else {
                return Ok(());
            };

            if super::codec::decode(owner.value())?.boot_generation != generation {
                return Ok(());
            }

            let mut archives = tx.open_table(ARCHIVES).map_err(into_io)?;
            let mut names = tx.open_table(NAMES).map_err(into_io)?;
            let mut chunks = tx.open_table(CHUNKS).map_err(into_io)?;
            let previous = archives
                .get(id)
                .map_err(into_io)?
                .map(|row| Archive::from_row(row.value()));
            let mut archive = previous.unwrap_or_else(|| Archive {
                name: name.to_owned(),
                generation,
                cursor: 0,
                first: 0,
                next: 0,
                bytes: 0,
                truncated: false,
                updated: 0,
            });

            if generation < archive.generation {
                return Ok(());
            }
            if generation > archive.generation {
                archive.generation = generation;
                archive.cursor = 0;
            }

            let first_new = entries.partition_point(|entry| entry.cursor < archive.cursor);
            if first_new == entries.len() {
                return Ok(());
            }

            for entry in &entries[first_new..] {
                archive.truncated |= entry.cursor > archive.cursor;
                archive.cursor = entry.cursor + 1;
                let payload = (
                    generation,
                    entry.timestamp_nanos,
                    entry.output == Output::Stderr,
                    entry.bytes.as_slice(),
                );
                chunks
                    .insert((id, archive.next), payload)
                    .map_err(into_io)?;
                archive.next += 1;
                archive.bytes += entry.bytes.len() as u64;
            }

            while archive.bytes > MAX_LOG_BYTES as u64
                || archive.next - archive.first > MAX_LOG_CHUNKS as u64
            {
                let removed = chunks
                    .remove((id, archive.first))
                    .map_err(into_io)?
                    .ok_or_else(|| {
                        io::Error::other("application log archive is missing a chunk")
                    })?;
                let (_, _, _, bytes) = removed.value();
                archive.bytes -= bytes.len() as u64;
                archive.first += 1;
                archive.truncated = true;
            }

            archive.updated = chrono::Utc::now().timestamp_micros();
            names.insert(name, id).map_err(into_io)?;
            archives.insert(id, archive.row()).map_err(into_io)?;

            // Reclaim retired histories first so an idle guest keeps its saved cursor.
            while archives.len().map_err(into_io)? > self.max_histories {
                let mut oldest = None;
                for row in archives.iter().map_err(into_io)? {
                    let (key, value) = row.map_err(into_io)?;
                    let candidate = key.value();
                    let (_, _, _, _, _, _, _, updated) = value.value();
                    if oldest.is_none_or(|(_, time)| updated < time)
                        && owners.get(candidate).map_err(into_io)?.is_none()
                    {
                        oldest = Some((candidate, updated));
                    }
                }

                // Recovery can still own older VMs after the configured instance limit drops.
                let Some((victim, _)) = oldest else {
                    break;
                };
                let removed = archives
                    .remove(victim)
                    .map_err(into_io)?
                    .ok_or_else(|| io::Error::other("log archive disappeared during eviction"))?;
                let (name, _, _, first, next, ..) = removed.value();
                if names
                    .get(name)
                    .map_err(into_io)?
                    .is_some_and(|row| row.value() == victim)
                {
                    names.remove(name).map_err(into_io)?;
                }
                chunks
                    .retain_in((victim, first)..(victim, next), |_, _| false)
                    .map_err(into_io)?;
            }

            Ok(())
        })
    }

    /// Resolves the retired runtime by handle or name and snapshots its chunks and cursor together.
    pub(crate) fn read(&self, runtime: &str) -> io::Result<Option<LogHistory>> {
        with_read_tx(&self.db, |tx| {
            let archives = tx.open_table(ARCHIVES).map_err(into_io)?;
            let id = if let Ok(launch) = Uuid::parse_str(runtime) {
                *launch.as_bytes()
            } else {
                let names = tx.open_table(NAMES).map_err(into_io)?;
                let Some(row) = names.get(runtime).map_err(into_io)? else {
                    return Ok(None);
                };

                row.value()
            };
            let Some(archive) = archives.get(id).map_err(into_io)? else {
                return Ok(None);
            };
            let (_, generation, cursor, first, next, _, truncated, _) = archive.value();

            let table = tx.open_table(CHUNKS).map_err(into_io)?;
            let mut chunks = Vec::new();
            for row in table.range((id, first)..(id, next)).map_err(into_io)? {
                let (_, value) = row.map_err(into_io)?;
                let (generation, timestamp_nanos, stderr, bytes) = value.value();
                chunks.push(LogChunk {
                    generation,
                    output: if stderr {
                        Output::Stderr
                    } else {
                        Output::Stdout
                    },
                    timestamp_nanos,
                    bytes: bytes.to_vec(),
                });
            }

            Ok(Some(LogHistory {
                generation,
                cursor,
                truncated,
                chunks,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::records::RuntimeInstanceRecord;
    use crate::runtime::resources::RuntimeOverhead;
    use crate::runtime::types::RuntimeInstanceRef;
    use crate::store::local::runtime::RuntimeInstanceStore;

    /// Records one owned launch so a test can exercise the same fence as a guest checkpoint.
    fn owner() -> RuntimeInstanceRecord {
        let launch_id = Uuid::new_v4();
        let overhead = RuntimeOverhead {
            generation: 1,
            max_vcpus: 1,
            ..Default::default()
        };

        RuntimeInstanceRecord {
            workload_id: Uuid::new_v4(),
            task_epoch: 1,
            launch_id,
            runtime: RuntimeInstanceRef::new("firecracker", launch_id.to_string()),
            boot_generation: 1,
            process: None,
            owned_paths: Vec::new(),
            attachments: Vec::new(),
            slot_ids: Vec::new(),
            gpu_device_ids: Vec::new(),
            resources: overhead.reserve(1000, 64 << 20, true).unwrap(),
            reserved_storage_bytes: 0,
            backend_state: Vec::new(),
        }
    }

    /// Confirms eviction keeps a continuation cursor and removes retired names under pressure.
    #[test]
    fn firecracker_logs_bound_output_and_retired_histories() {
        let directory = tempfile::tempdir().unwrap();
        let database = Arc::new(Database::create(directory.path().join("state.redb")).unwrap());
        let instances = RuntimeInstanceStore::new(database).unwrap();
        let mut logs = instances.logs(1).unwrap();
        logs.max_histories = 1;

        let first_name = "first-workload";
        let first = owner();
        instances.put(&first).unwrap();

        let chunk_bytes = 16 * 1024;
        let chunks_per_history = MAX_LOG_BYTES / chunk_bytes;
        let entries: Vec<_> = (0..=chunks_per_history as u64)
            .map(|cursor| LogEntry {
                cursor,
                output: Output::Stderr,
                bytes: vec![b'x'; chunk_bytes],
                timestamp_nanos: cursor,
            })
            .collect();
        logs.append(first.launch_id, first_name, first.boot_generation, &entries)
            .unwrap();

        let history = logs.read(first_name).unwrap().unwrap();
        assert!(
            history.truncated,
            "eviction should mark the history as truncated"
        );
        assert_eq!(history.chunks.len(), chunks_per_history);
        assert_eq!(history.chunks[0].timestamp_nanos, 1);
        assert_eq!(history.cursor, entries.len() as u64);

        instances.remove(first.launch_id).unwrap();
        let next_name = "next-workload";
        let next = owner();
        instances.put(&next).unwrap();
        logs.append(
            next.launch_id,
            next_name,
            next.boot_generation,
            &entries[..1],
        )
        .unwrap();
        logs.append(first.launch_id, first_name, first.boot_generation, &entries)
            .unwrap();

        assert!(
            logs.read(first_name).unwrap().is_none(),
            "retired name should be evicted"
        );
        assert!(logs.read(&first.launch_id.to_string()).unwrap().is_none());
        let history = logs.read(next_name).unwrap().unwrap();
        assert_eq!(history.chunks.len(), 1);
        assert_eq!(history.chunks[0].output, Output::Stderr);
    }
}
