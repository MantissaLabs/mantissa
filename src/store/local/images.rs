use std::sync::Arc;

use mantissa_protocol::images_capnp::image_lease;
use mantissa_store::database::Database;
use redb::{ReadableTable, TableDefinition};
use uuid::Uuid;

use crate::images::leases::{
    ImageOwner, LeaseRecord, LeaseState, SessionDisk, read_volume_keys, write_volume_keys,
};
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

    /// Record the owner before allocating a disk, retaining it for a session or deleting it.
    pub(crate) fn put(&self, record: &LeaseRecord) -> std::io::Result<()> {
        let mut message = capnp::message::Builder::new_default();
        let mut builder = message.init_root::<image_lease::Builder<'_>>();
        builder.set_id(record.id.as_bytes());
        builder.set_workload_id(record.owner.workload_id.as_bytes());
        builder.set_task_epoch(record.owner.task_epoch);
        builder.set_launch_attempt(record.owner.launch_attempt);
        builder.set_cache_key(&record.cache_key);
        builder.set_disk_bytes(record.disk_bytes);

        if let Some(session) = &record.session {
            builder.set_session_id(session.session_id.as_bytes());
            if let Some(run_id) = session.restore_run_id {
                builder.set_restore_run_id(run_id.as_bytes());
            }

            let volumes = builder
                .reborrow()
                .init_volumes(session.volumes.len() as u32);
            write_volume_keys(volumes, &session.volumes);
        }

        match &record.state {
            LeaseState::Preparing => builder.set_preparing(()),
            LeaseState::Writable => builder.set_writable(()),
            LeaseState::Retained => builder.set_retained(()),
            LeaseState::Verified(digest) => builder.set_verified(digest.as_str()),
        }

        let bytes = capnp::serialize::write_message_to_words(&message);

        with_write_tx(&self.0, |tx| {
            tx.open_table(LEASES)
                .map_err(into_io)?
                .insert(*record.id.as_bytes(), bytes.as_slice())
                .map_err(into_io)?;
            Ok(())
        })
    }

    /// Publish the new in-memory state only after the lease is durable.
    pub(crate) fn set_state(
        &self,
        record: &mut LeaseRecord,
        state: LeaseState,
    ) -> std::io::Result<()> {
        let updated = LeaseRecord {
            state,
            ..record.clone()
        };
        self.put(&updated)?;
        *record = updated;

        Ok(())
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
                    session: read_session(reader)?,
                    state: match reader.which().map_err(into_io)? {
                        image_lease::Preparing(()) => LeaseState::Preparing,
                        image_lease::Writable(()) => LeaseState::Writable,
                        image_lease::Retained(()) => LeaseState::Retained,
                        image_lease::Verified(digest) => LeaseState::Verified(
                            digest
                                .map_err(into_io)?
                                .to_str()
                                .map_err(into_io)?
                                .to_owned(),
                        ),
                    },
                });
            }

            Ok(records)
        })
    }

    /// Removes ownership only after the disk and its directory have been deleted.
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

/// Reconstructs the source choice so a retry cannot switch to another session's disk.
fn read_session(reader: image_lease::Reader<'_>) -> std::io::Result<Option<Arc<SessionDisk>>> {
    if !reader.has_session_id() && !reader.has_restore_run_id() && !reader.has_volumes() {
        return Ok(None);
    }

    let session_id =
        Uuid::from_slice(reader.get_session_id().map_err(into_io)?).map_err(into_io)?;
    let restore_run_id = if reader.has_restore_run_id() {
        let bytes = reader.get_restore_run_id().map_err(into_io)?;
        Some(Uuid::from_slice(bytes).map_err(into_io)?)
    } else {
        None
    };

    let volumes =
        read_volume_keys(reader.get_volumes().map_err(into_io)?).map_err(std::io::Error::other)?;

    Ok(Some(Arc::new(SessionDisk {
        session_id,
        restore_run_id,
        volumes,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mantissa_volume::{VolumeGeneration, VolumeId, catalog::ReplicaKey};
    use sha2::{Digest, Sha256};

    /// Each restart must recover the same source, owner and stage before deciding
    /// whether a disk can be mounted, verified or removed.
    #[test]
    fn session_lease_preserves_ownership_across_disk_transitions() -> std::io::Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("leases.redb");
        let database = Database::create(&path).map_err(into_io)?;
        let store = ImageLeaseStore::new(Arc::new(database))?;

        let workspace_id = VolumeId::new(Uuid::new_v4()).unwrap();
        let generation = VolumeGeneration::new(3).unwrap();
        let workspace = ReplicaKey::new(workspace_id, generation);
        let mut record = LeaseRecord {
            id: Uuid::new_v4(),
            owner: ImageOwner {
                workload_id: Uuid::new_v4(),
                task_epoch: 3,
                launch_attempt: 2,
            },
            cache_key: blake3::hash(b"base").to_hex().to_string(),
            disk_bytes: 64 << 20,
            session: Some(Arc::new(SessionDisk {
                session_id: Uuid::new_v4(),
                restore_run_id: Some(Uuid::new_v4()),
                volumes: vec![workspace],
            })),
            state: LeaseState::Preparing,
        };
        store.put(&record)?;
        assert_eq!(store.list()?, [record.clone()]);

        let digest = format!("sha256:{:x}", Sha256::digest(b"saved disk"));
        for state in [
            LeaseState::Writable,
            LeaseState::Retained,
            LeaseState::Verified(digest),
        ] {
            store.set_state(&mut record, state)?;
            assert_eq!(store.list()?, [record.clone()]);
        }

        drop(store);
        let database = Database::open(path).map_err(into_io)?;
        let store = ImageLeaseStore::new(Arc::new(database))?;
        assert_eq!(store.list()?, [record]);

        Ok(())
    }
}
