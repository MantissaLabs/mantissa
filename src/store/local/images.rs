use std::sync::Arc;

use mantissa_protocol::images_capnp::image_lease;
use mantissa_store::database::Database;
use redb::{ReadableTable, TableDefinition};
use uuid::Uuid;

use crate::images::leases::{ImageOwner, LeaseRecord};
use crate::store::tx::{into_io, with_read_tx, with_write_tx};

const LEASES: TableDefinition<[u8; 16], &'static [u8]> =
    TableDefinition::new("runtime_image_leases_local");

pub(crate) struct ImageLeaseStore(Arc<Database>);

impl ImageLeaseStore {
    /// Keeps image ownership outside the replicated store registry and opens it before recovery.
    pub(crate) fn new(database: Arc<Database>) -> std::io::Result<Self> {
        with_write_tx(&database, |tx| {
            tx.open_table(LEASES).map_err(into_io)?;
            Ok(())
        })?;

        Ok(Self(database))
    }

    /// Persists the disk owner before a worker can allocate its private writable copy.
    pub(crate) fn put(&self, record: &LeaseRecord) -> std::io::Result<()> {
        let mut message = capnp::message::Builder::new_default();
        let mut builder = message.init_root::<image_lease::Builder<'_>>();
        builder.set_id(record.id.as_bytes());
        builder.set_workload_id(record.owner.workload_id.as_bytes());
        builder.set_task_epoch(record.owner.task_epoch);
        builder.set_launch_attempt(record.owner.launch_attempt);
        builder.set_cache_key(&record.cache_key);
        builder.set_disk_bytes(record.disk_bytes);
        builder.set_ready(record.ready);

        let bytes = capnp::serialize::write_message_to_words(&message);

        with_write_tx(&self.0, |tx| {
            tx.open_table(LEASES)
                .map_err(into_io)?
                .insert(*record.id.as_bytes(), bytes.as_slice())
                .map_err(into_io)?;
            Ok(())
        })
    }

    /// Restores every reference before cache eviction can begin after daemon restart.
    pub(crate) fn list(&self) -> std::io::Result<Vec<LeaseRecord>> {
        with_read_tx(&self.0, |tx| {
            let table = tx.open_table(LEASES).map_err(into_io)?;
            let mut records = Vec::new();

            for entry in table.iter().map_err(into_io)? {
                let (key, bytes) = entry.map_err(into_io)?;
                let message = capnp::serialize::read_message(
                    &mut std::io::Cursor::new(bytes.value()),
                    capnp::message::ReaderOptions::new(),
                )
                .map_err(into_io)?;
                let reader = message
                    .get_root::<image_lease::Reader<'_>>()
                    .map_err(into_io)?;
                let id = Uuid::from_slice(reader.get_id().map_err(into_io)?).map_err(into_io)?;
                if id.as_bytes() != &key.value() {
                    return Err(std::io::Error::other(
                        "image lease key differs from its owner",
                    ));
                }

                records.push(LeaseRecord {
                    id,
                    owner: ImageOwner {
                        workload_id: Uuid::from_slice(reader.get_workload_id().map_err(into_io)?)
                            .map_err(into_io)?,
                        task_epoch: reader.get_task_epoch(),
                        launch_attempt: reader.get_launch_attempt(),
                    },
                    cache_key: reader
                        .get_cache_key()
                        .map_err(into_io)?
                        .to_str()
                        .map_err(into_io)?
                        .into(),
                    disk_bytes: reader.get_disk_bytes(),
                    ready: reader.get_ready(),
                });
            }

            Ok(records)
        })
    }

    /// Removes ownership only after its writable inode and directory have been deleted.
    pub(crate) fn remove(&self, id: Uuid) -> std::io::Result<()> {
        with_write_tx(&self.0, |tx| {
            tx.open_table(LEASES)
                .map_err(into_io)?
                .remove(*id.as_bytes())
                .map_err(into_io)?;
            Ok(())
        })
    }
}
