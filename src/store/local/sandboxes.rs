//! Create retries belong to the daemon that accepted the request. Workload
//! assignments and their removal still replicate through the workload store.

use crate::store::tx::{into_io, with_read_tx, with_write_tx};
use mantissa_store::database::{Database, WriteTransaction};
use redb::{ReadableTable, TableDefinition};
use std::io;
use uuid::Uuid;

type Id = [u8; 16];
type Digest = [u8; 32];

const REQUESTS: TableDefinition<Id, (Digest, Id, u64)> = TableDefinition::new("sandbox_requests");
const ASSIGNMENTS: TableDefinition<Id, (Id, u64, u64)> =
    TableDefinition::new("sandbox_assignments");
const EXPIRY: TableDefinition<(u64, Id), Id> = TableDefinition::new("sandbox_receipt_expiry");
const RETENTION_SECS: u64 = 24 * 60 * 60;

pub(crate) enum Claim {
    New { id: Uuid, expires_at: u64 },
    Retry(Uuid),
    Conflict,
}

/// Claim the request before resolving images or taking scheduler leases.
/// A retry can only look up this ID, even after an interrupted submission.
pub(crate) fn claim(
    db: &Database,
    request: Uuid,
    digest: Digest,
    now: u64,
    lifetime: u32,
) -> io::Result<Claim> {
    with_write_tx(db, |tx| {
        let mut requests = tx.open_table(REQUESTS).map_err(into_io)?;
        let mut expiry = tx.open_table(EXPIRY).map_err(into_io)?;

        if let Some(record) = requests.get(request.into_bytes()).map_err(into_io)? {
            let (original, id, _) = record.value();
            return Ok(if digest == original {
                Claim::Retry(Uuid::from_bytes(id))
            } else {
                Claim::Conflict
            });
        }

        let id = Uuid::new_v4();
        let expires_at = now
            .checked_add(u64::from(lifetime))
            .ok_or_else(|| io::Error::other("sandbox deadline overflow"))?;
        let forget_at = expires_at.saturating_add(RETENTION_SECS);
        requests
            .insert(request.into_bytes(), (digest, id.into_bytes(), forget_at))
            .map_err(into_io)?;
        expiry
            .insert((forget_at, id.into_bytes()), request.into_bytes())
            .map_err(into_io)?;

        Ok(Claim::New { id, expires_at })
    })
}

/// Save the worker and epoch in the same transaction as the assignment.
/// This also identifies sandbox tombstones after workload details disappear.
pub(crate) fn assign(
    tx: &WriteTransaction,
    id: Uuid,
    node: Uuid,
    epoch: u64,
    expires_at: u64,
) -> io::Result<()> {
    let mut assignments = tx.open_table(ASSIGNMENTS).map_err(into_io)?;
    let identity = (node.into_bytes(), epoch, expires_at);
    if let Some(existing) = assignments.get(id.into_bytes()).map_err(into_io)? {
        if existing.value() != identity {
            return Err(io::Error::other("sandbox assignment changed"));
        }
        return Ok(());
    }

    assignments
        .insert(id.into_bytes(), identity)
        .map_err(into_io)?;

    let mut expiry = tx.open_table(EXPIRY).map_err(into_io)?;
    let key = (expires_at.saturating_add(RETENTION_SECS), id.into_bytes());
    if expiry.get(key).map_err(into_io)?.is_none() {
        // A remote worker has no local create request.
        expiry.insert(key, [0; 16]).map_err(into_io)?;
    }

    Ok(())
}

/// Look up the original worker even while gossip is catching up.
pub(crate) fn assignment(db: &Database, id: Uuid) -> io::Result<Option<(Uuid, u64, u64)>> {
    with_read_tx(db, |tx| {
        let assignments = match tx.open_table(ASSIGNMENTS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(into_io(error)),
        };

        Ok(assignments
            .get(id.into_bytes())
            .map_err(into_io)?
            .map(|record| {
                let (node, epoch, expires_at) = record.value();
                (Uuid::from_bytes(node), epoch, expires_at)
            }))
    })
}

/// Release only a definitively rejected request. A committed assignment is
/// conclusive even if the caller lost the response to its write.
pub(crate) fn reject(db: &Database, request: Uuid, id: Uuid) -> io::Result<()> {
    with_write_tx(db, |tx| {
        let assignments = tx.open_table(ASSIGNMENTS).map_err(into_io)?;
        if assignments.get(id.into_bytes()).map_err(into_io)?.is_some() {
            return Ok(());
        }

        let mut requests = tx.open_table(REQUESTS).map_err(into_io)?;
        let Some((_, sandbox, deadline)) = requests
            .get(request.into_bytes())
            .map_err(into_io)?
            .map(|record| record.value())
        else {
            return Ok(());
        };

        // A delayed rejection must never remove a newer claim after retention ends.
        if sandbox != id.into_bytes() {
            return Ok(());
        }

        requests.remove(request.into_bytes()).map_err(into_io)?;
        tx.open_table(EXPIRY)
            .map_err(into_io)?
            .remove((deadline, sandbox))
            .map_err(into_io)?;

        Ok(())
    })
}

/// Reap a bounded batch on every worker, including those that only receive
/// remote assignments. Avoid a write transaction when no receipts are due.
pub(crate) fn collect_expired(db: &Database, now: u64) -> io::Result<()> {
    let due = with_read_tx(db, |tx| {
        let expiry = match tx.open_table(EXPIRY) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(error) => return Err(into_io(error)),
        };

        Ok(expiry
            .first()
            .map_err(into_io)?
            .is_some_and(|(key, _)| key.value().0 <= now))
    })?;
    if !due {
        return Ok(());
    }

    with_write_tx(db, |tx| {
        let mut requests = tx.open_table(REQUESTS).map_err(into_io)?;
        let mut assignments = tx.open_table(ASSIGNMENTS).map_err(into_io)?;
        let mut expiry = tx.open_table(EXPIRY).map_err(into_io)?;

        let expired = expiry
            .range(..=(now, [u8::MAX; 16]))
            .map_err(into_io)?
            .take(256)
            .map(|entry| {
                let (key, value) = entry.map_err(into_io)?;
                Ok((key.value(), value.value()))
            })
            .collect::<io::Result<Vec<_>>>()?;

        for (key, request_id) in expired {
            expiry.remove(key).map_err(into_io)?;
            assignments.remove(key.1).map_err(into_io)?;
            if request_id != [0; 16] {
                requests.remove(request_id).map_err(into_io)?;
            }
        }

        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retry keys, assignments and the retention boundary must survive a daemon restart.
    #[test]
    fn assignment_survives_reopen_until_retention_ends() {
        let directory = tempfile::tempdir().expect("receipt directory");
        let path = directory.path().join("daemon.redb");
        let request = Uuid::new_v4();
        let digest = *blake3::hash(b"busybox workspace").as_bytes();
        let worker = Uuid::new_v4();
        let now = 100;
        let lifetime = 60;
        let epoch = 0;

        let db = Database::create(&path).expect("create database");
        let Claim::New { id, expires_at } =
            claim(&db, request, digest, now, lifetime).expect("first claim")
        else {
            panic!("new request failed to claim an ID");
        };
        with_write_tx(&db, |tx| assign(tx, id, worker, epoch, expires_at))
            .expect("save assignment");
        drop(db);

        let db = Database::open(&path).expect("reopen database");
        let forget_at = expires_at + RETENTION_SECS;
        collect_expired(&db, forget_at - 1).expect("retain receipt");
        reject(&db, request, id).expect("late rejection cannot remove an assignment");

        let saved = assignment(&db, id).expect("read assignment");
        assert_eq!(saved, Some((worker, epoch, expires_at)));
        let retry = claim(&db, request, digest, now + 1, lifetime).expect("repeat request");
        assert!(matches!(retry, Claim::Retry(original) if original == id));

        collect_expired(&db, forget_at).expect("collect expired receipt");
        assert_eq!(assignment(&db, id).expect("read after collection"), None);

        let fresh =
            claim(&db, request, digest, forget_at, lifetime).expect("claim after retention");
        assert!(matches!(fresh, Claim::New { id: other, .. } if other != id));
    }
}
