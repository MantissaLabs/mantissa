use super::{Catalog, Instance};
use crate::images::ImageOwner;
use anyhow::{Context, Result, ensure};
use parking_lot::RwLock;
use std::sync::Arc;
use tokio::sync::{Mutex, watch};
use uuid::Uuid;

pub(super) enum InstanceCreation<'a> {
    Existing(Arc<Mutex<Instance>>),
    Pending(watch::Receiver<()>),
    Reserved(InstanceReservation<'a>),
}

/// Holds one launch's identity and slots until it enters inventory or preparation stops.
pub(super) struct InstanceReservation<'a> {
    catalog: &'a RwLock<Catalog>,
    name: String,
    owner: (Uuid, u64),
    slots: Vec<u64>,
    gpus: Vec<String>,
    pub(super) uid: u32,
    pub(super) cid: u32,
    completion: Option<watch::Sender<()>>,
}

impl<'a> InstanceReservation<'a> {
    /// Claims identifiers together so separate launches can prepare disks without sharing them.
    pub(super) fn claim(
        catalog: &'a RwLock<Catalog>,
        name: &str,
        owner: ImageOwner,
        slots: &[u64],
        gpus: &[String],
    ) -> Result<InstanceCreation<'a>> {
        let mut inventory = catalog.write();
        if let Some(handle) = inventory.names.get(name) {
            let instance = inventory
                .instances
                .get(handle)
                .cloned()
                .context("named microVM is missing from inventory")?;
            return Ok(InstanceCreation::Existing(instance));
        }
        if let Some(completion) = inventory.pending.get(name) {
            return Ok(InstanceCreation::Pending(completion.clone()));
        }

        let assignment = (owner.workload_id, owner.task_epoch);
        ensure!(
            !inventory.owners.contains(&assignment),
            "microVM workload assignment already owns an instance"
        );
        ensure!(
            slots.iter().all(|slot| !inventory.slots.contains_key(slot)),
            "scheduler slots are still owned by another microVM instance"
        );

        ensure!(
            gpus.iter().all(|id| !inventory.gpus.contains_key(id)),
            "GPU is still owned by another microVM instance"
        );

        let uid = *inventory
            .free_uids
            .first()
            .context("microVM host identity range is exhausted")?;
        let cid = *inventory
            .free_cids
            .first()
            .context("microVM vsock address range is exhausted")?;

        let (completion, receiver) = watch::channel(());
        inventory.pending.insert(name.to_owned(), receiver);
        inventory.owners.insert(assignment);
        inventory.free_uids.remove(&uid);
        inventory.free_cids.remove(&cid);
        for slot in slots {
            inventory.slots.insert(*slot, owner.workload_id);
        }

        for id in gpus {
            inventory.gpus.insert(id.clone(), owner.workload_id);
        }

        Ok(InstanceCreation::Reserved(Self {
            catalog,
            name: name.to_owned(),
            owner: assignment,
            slots: slots.to_vec(),
            gpus: gpus.to_vec(),
            uid,
            cid,
            completion: Some(completion),
        }))
    }

    /// Gives inventory the reservation before notifying callers waiting on this launch name.
    pub(super) fn publish(mut self, instance: Instance) {
        let handle = instance.record.runtime.handle.clone();
        let mut catalog = self.catalog.write();
        catalog.pending.remove(&self.name);
        catalog.names.insert(self.name.clone(), handle.clone());
        catalog
            .instances
            .insert(handle, Arc::new(Mutex::new(instance)));
        drop(catalog);

        drop(self.completion.take());
    }
}

impl Drop for InstanceReservation<'_> {
    /// Releases identifiers on failure before waking any callers waiting to retry this name.
    fn drop(&mut self) {
        if self.completion.is_none() {
            return;
        }

        let mut catalog = self.catalog.write();
        catalog.pending.remove(&self.name);
        catalog.owners.remove(&self.owner);
        catalog.free_uids.insert(self.uid);
        catalog.free_cids.insert(self.cid);
        for slot in &self.slots {
            catalog.slots.remove(slot);
        }
        for id in &self.gpus {
            catalog.gpus.remove(id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Creates distinct assignments for reservation tests without starting a guest.
    fn image_owner() -> ImageOwner {
        ImageOwner {
            workload_id: Uuid::new_v4(),
            task_epoch: 1,
            launch_attempt: 1,
        }
    }

    /// Extracts a new reservation before any of the launch's disk preparation begins.
    fn reserve<'a>(
        catalog: &'a RwLock<Catalog>,
        name: &str,
        owner: ImageOwner,
        slots: &[u64],
    ) -> InstanceReservation<'a> {
        match InstanceReservation::claim(catalog, name, owner, slots, &[]).expect("claim identity")
        {
            InstanceCreation::Reserved(reservation) => reservation,
            _ => panic!("expected to reserve identifiers for {name}"),
        }
    }

    /// Two pending launches cannot acquire the same GPU, even with separate slots.
    #[test]
    fn firecracker_gpu_claim_is_exclusive_until_rollback() {
        let catalog = RwLock::new(Catalog {
            free_uids: [80000, 80001].into(),
            free_cids: [3, 4].into(),
            ..Default::default()
        });
        let gpus = ["vfio:0000:01:00.0".to_owned()];
        let first = InstanceReservation::claim(&catalog, "first", image_owner(), &[1], &gpus)
            .expect("first GPU claim");
        let second = image_owner();

        assert!(
            InstanceReservation::claim(&catalog, "second", second, &[2], &gpus).is_err(),
            "a pending launch already owns the GPU"
        );

        drop(first);
        let retry = InstanceReservation::claim(&catalog, "second", second, &[2], &gpus)
            .expect("reclaim GPU after rollback");
        assert!(matches!(retry, InstanceCreation::Reserved(_)));
    }

    /// Simulates overlapping disk preparations and a failure before one launch enters inventory.
    #[test]
    fn pending_launches_reserve_separate_identities_and_release_them_on_failure() {
        let catalog = RwLock::new(Catalog {
            free_uids: [80000, 80001].into(),
            free_cids: [3, 4].into(),
            ..Default::default()
        });
        let first_owner = image_owner();
        let second_owner = image_owner();
        let first = reserve(&catalog, "first", first_owner, &[1]);

        let pending = InstanceReservation::claim(&catalog, "first", first_owner, &[1], &[])
            .expect("look up the pending launch by name");
        let InstanceCreation::Pending(completion) = pending else {
            panic!("a second caller for the same name must wait");
        };

        // A pending launch owns its assignment and slots even before its disk is ready.
        assert!(
            InstanceReservation::claim(&catalog, "duplicate-owner", first_owner, &[2], &[])
                .is_err()
        );
        assert!(
            InstanceReservation::claim(&catalog, "duplicate-slot", second_owner, &[1], &[])
                .is_err()
        );
        let second = reserve(&catalog, "second", second_owner, &[2]);
        assert_ne!(first.uid, second.uid);
        assert_ne!(first.cid, second.cid);

        // Dropping a failed reservation makes the name and identifiers available for a retry.
        let uid = first.uid;
        let cid = first.cid;
        drop(first);
        assert!(
            completion.has_changed().is_err(),
            "the waiting caller should be notified"
        );
        let retry = reserve(&catalog, "first", first_owner, &[1]);
        assert_eq!(retry.uid, uid);
        assert_eq!(retry.cid, cid);
        assert!(
            catalog.read().instances.is_empty(),
            "pending launches must stay out of inventory"
        );
    }
}
