use std::io;
use std::sync::Arc;

use mantissa_store::database::Database;
use redb::{ReadableTable, TableDefinition};
use uuid::Uuid;

use crate::runtime::records::RuntimeInstanceRecord;
use crate::store::tx::{into_io, with_read_tx, with_write_tx};

mod codec;
#[cfg(target_os = "linux")]
pub(crate) mod logs;

const INSTANCES: TableDefinition<[u8; 16], &'static [u8]> =
    TableDefinition::new("runtime_instances_local");
const GENERATION: TableDefinition<&'static str, u64> =
    TableDefinition::new("runtime_publication_local");
const RESTARTS: TableDefinition<[u8; 16], (u64, u64, u32, u64)> =
    TableDefinition::new("workload_restarts_local");

/// Retry history for the current node assignment, independent of application launch data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WorkloadRestart {
    pub task_epoch: u64,
    pub previous_attempt: u64,
    pub retries: u32,
    pub ready_at_ms: u64,
}

impl WorkloadRestart {
    /// Loads the decision that must survive daemon downtime before a stopped workload can restart.
    pub(crate) fn load(db: &Database, id: Uuid) -> io::Result<Option<Self>> {
        with_read_tx(db, |tx| {
            let table = match tx.open_table(RESTARTS) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
                Err(error) => return Err(into_io(error)),
            };

            Ok(table.get(*id.as_bytes()).map_err(into_io)?.map(|value| {
                let (task_epoch, previous_attempt, retries, ready_at_ms) = value.value();

                Self {
                    task_epoch,
                    previous_attempt,
                    retries,
                    ready_at_ms,
                }
            }))
        })
    }

    /// Commits the retry before the workload phase can announce its next launch.
    pub(crate) fn save(self, db: &Database, id: Uuid) -> io::Result<()> {
        with_write_tx(db, |tx| {
            let value = (
                self.task_epoch,
                self.previous_attempt,
                self.retries,
                self.ready_at_ms,
            );
            tx.open_table(RESTARTS)
                .map_err(into_io)?
                .insert(*id.as_bytes(), value)
                .map_err(into_io)?;

            Ok(())
        })
    }

    /// Removes retry history once this node has accepted workload deletion.
    pub(crate) fn remove(db: &Database, id: Uuid, through_epoch: u64) -> io::Result<()> {
        with_write_tx(db, |tx| {
            let mut table = tx.open_table(RESTARTS).map_err(into_io)?;
            let obsolete = table
                .get(*id.as_bytes())
                .map_err(into_io)?
                .is_some_and(|value| value.value().0 <= through_epoch);

            if obsolete {
                table.remove(*id.as_bytes()).map_err(into_io)?;
            }

            Ok(())
        })
    }
}

/// Advances the local owner's durable publication order before support is advertised.
/// Malformed or exhausted counters fail startup rather than reviving an older advertisement.
pub fn next_runtime_publication_generation(db: &Database) -> io::Result<u64> {
    with_write_tx(db, |tx| {
        let mut table = tx.open_table(GENERATION).map_err(into_io)?;
        let current = table
            .get("generation")
            .map_err(into_io)?
            .map(|value| value.value())
            .unwrap_or_default();
        let next = current
            .checked_add(1)
            .ok_or_else(|| io::Error::other("runtime publication generation exhausted"))?;
        table.insert("generation", next).map_err(into_io)?;

        Ok(next)
    })
}

/// Records a backend before its first healthy advertisement can admit workloads.
pub fn remember_runtime_backend(db: &Database, kind: &str) -> io::Result<()> {
    with_write_tx(db, |tx| {
        tx.open_table(GENERATION)
            .map_err(into_io)?
            .insert(format!("backend:{kind}").as_str(), 1)
            .map_err(into_io)?;
        Ok(())
    })
}

/// Keeps a previously enabled backend registered for cleanup after configuration disables it.
pub fn runtime_backend_known(db: &Database, kind: &str) -> io::Result<bool> {
    with_write_tx(db, |tx| {
        let table = tx.open_table(GENERATION).map_err(into_io)?;
        Ok(table
            .get(format!("backend:{kind}").as_str())
            .map_err(into_io)?
            .is_some())
    })
}

/// Local instance ownership that survives daemon restart without entering gossip.
#[derive(Clone)]
pub struct RuntimeInstanceStore {
    db: Arc<Database>,
}

impl RuntimeInstanceStore {
    /// Opens the Firecracker application log tables when that backend is registered.
    #[cfg(target_os = "linux")]
    pub(crate) fn logs(&self, max_instances: u32) -> io::Result<logs::RuntimeLogStore> {
        logs::RuntimeLogStore::new(self.db.clone(), max_instances)
    }

    /// Opens the local instance table before runtime recovery starts.
    pub fn new(db: Arc<Database>) -> io::Result<Self> {
        with_write_tx(&db, |tx| {
            tx.open_table(INSTANCES).map_err(into_io)?;
            Ok(())
        })?;

        Ok(Self { db })
    }

    /// Saves ownership before the runtime exposes a newly acquired process or attachment.
    pub fn put(&self, record: &RuntimeInstanceRecord) -> io::Result<()> {
        let bytes = codec::encode(record);
        with_write_tx(&self.db, |tx| {
            tx.open_table(INSTANCES)
                .map_err(into_io)?
                .insert(*record.launch_id.as_bytes(), bytes.as_slice())
                .map_err(into_io)?;
            Ok(())
        })
    }

    /// Returns saved ownership so recovery can distinguish an old process from PID reuse.
    pub fn get(&self, launch_id: Uuid) -> io::Result<Option<RuntimeInstanceRecord>> {
        with_read_tx(&self.db, |tx| {
            let table = tx.open_table(INSTANCES).map_err(into_io)?;
            table
                .get(*launch_id.as_bytes())
                .map_err(into_io)?
                .map(|value| {
                    let record = codec::decode(value.value())?;
                    if record.launch_id != launch_id {
                        return Err(io::Error::other(
                            "runtime instance ownership key does not match its record",
                        ));
                    }

                    Ok(record)
                })
                .transpose()
        })
    }

    /// Lists all saved ownership, including instances whose workloads have been deleted.
    pub fn list(&self) -> io::Result<Vec<RuntimeInstanceRecord>> {
        with_read_tx(&self.db, |tx| {
            let table = tx.open_table(INSTANCES).map_err(into_io)?;
            let mut instances = Vec::new();
            for row in table.iter().map_err(into_io)? {
                let (key, value) = row.map_err(into_io)?;
                let record: RuntimeInstanceRecord = codec::decode(value.value())?;
                if record.launch_id.as_bytes() != &key.value() {
                    return Err(io::Error::other(
                        "runtime instance ownership key does not match its record",
                    ));
                }
                instances.push(record);
            }

            Ok(instances)
        })
    }

    /// Drops ownership only after runtime and attachment cleanup has completed.
    pub fn remove(&self, launch_id: Uuid) -> io::Result<()> {
        with_write_tx(&self.db, |tx| {
            tx.open_table(INSTANCES)
                .map_err(into_io)?
                .remove(*launch_id.as_bytes())
                .map_err(into_io)?;
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::resources::RuntimeOverhead;
    use crate::runtime::types::RuntimeInstanceRef;

    /// Local publication order and ownership survive reopening the database.
    /// The shared store preserves each backend's recovery bytes without decoding them.
    #[test]
    fn runtime_ownership_and_publication_order_survive_restart() {
        let directory = tempfile::tempdir().expect("runtime store directory");
        let path = directory.path().join("state.redb");
        let workload_id = Uuid::new_v4();
        let record = RuntimeInstanceRecord {
            workload_id,
            task_epoch: 7,
            launch_id: Uuid::new_v4(),
            runtime: RuntimeInstanceRef::new("firecracker", "instance"),
            boot_generation: 2,
            process: Some(crate::runtime::records::RuntimeProcessIdentity {
                pid: 100,
                start_time_ticks: 200,
                host_boot_id: Uuid::new_v4(),
            }),
            owned_paths: vec!["/var/lib/mantissa/microvm/instance".into()],
            attachments: vec![
                crate::runtime::records::RuntimeAttachment {
                    id: Uuid::new_v4(),
                    source: crate::runtime::records::RuntimeAttachmentSource::HostPath(
                        "/host/data".into(),
                    ),
                    target: "/data".into(),
                    read_only: true,
                },
                crate::runtime::records::RuntimeAttachment {
                    id: Uuid::new_v4(),
                    source: crate::runtime::records::RuntimeAttachmentSource::BlockDevice(
                        "/dev/ublkb0".into(),
                    ),
                    target: "/storage".into(),
                    read_only: false,
                },
            ],
            slot_ids: vec![1, 2],
            gpu_device_ids: Vec::new(),
            resources: RuntimeOverhead::default()
                .reserve(1000, 1024, false)
                .expect("reserve test resources"),
            reserved_storage_bytes: 4096,
            backend_state: b"first backend's recovery bytes".to_vec(),
        };

        {
            let database =
                Arc::new(Database::create(&path).expect("create local runtime database"));
            let store = RuntimeInstanceStore::new(database.clone()).expect("open runtime store");
            assert_eq!(
                next_runtime_publication_generation(&database).expect("first publication"),
                1
            );
            remember_runtime_backend(&database, "firecracker").expect("remember backend");
            store.put(&record).expect("save instance ownership");
        }

        let database = Arc::new(Database::create(&path).expect("reopen local runtime database"));
        let store = RuntimeInstanceStore::new(database.clone()).expect("reopen runtime store");

        assert_eq!(
            next_runtime_publication_generation(&database).expect("next publication"),
            2
        );
        assert!(runtime_backend_known(&database, "firecracker").expect("saved backend"));
        assert_eq!(
            store.get(record.launch_id).expect("read instance"),
            Some(record.clone())
        );
        assert_eq!(
            store.list().expect("list instance ownership"),
            vec![record.clone()]
        );

        let mut next_attempt = record.clone();
        next_attempt.launch_id = Uuid::new_v4();
        next_attempt.runtime = RuntimeInstanceRef::new("example-vmm", "instance");
        next_attempt.backend_state = b"another backend's recovery bytes".to_vec();
        store
            .put(&next_attempt)
            .expect("save another workload attempt");

        assert_eq!(store.list().expect("list both workload attempts").len(), 2);
        assert_eq!(
            store.get(record.launch_id).expect("read original launch"),
            Some(record.clone())
        );
        assert_eq!(
            store
                .get(next_attempt.launch_id)
                .expect("read other backend"),
            Some(next_attempt.clone())
        );

        store
            .remove(next_attempt.launch_id)
            .expect("remove later attempt");

        store
            .remove(record.launch_id)
            .expect("remove cleaned instance");
        store
            .remove(record.launch_id)
            .expect("repeat completed cleanup");

        assert!(store.list().expect("list after cleanup").is_empty());
    }
}
