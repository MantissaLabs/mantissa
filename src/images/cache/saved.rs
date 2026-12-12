use std::sync::Arc;

use mantissa_registry::Digest;
use uuid::Uuid;

use crate::images::leases::{ImageOwner, LeaseRecord, LeaseState};
use crate::images::{ImageError, ImageResult};
use crate::runtime::records::PreparedImage;

use super::{
    DiskCache, PinnedSnapshot, RuntimeStorageReservation, SnapshotSource, cache_io, file_digest,
    open_disk, sync_directory,
};

/// A session can discard its disk even if the cached base was lost during a restart.
pub(super) enum SavedImage {
    Available(PreparedImage),
    MissingBase {
        _reservation: RuntimeStorageReservation,
    },
}

/// Keep the lease owner and verified digest with the disk while a restore
/// or publication reads it. Discard waits until the image is released.
pub(super) struct VerifiedDisk {
    pub owner: ImageOwner,
    pub image: PreparedImage,
    pub digest: String,
}

impl SnapshotSource {
    /// Include the session in the digest so another session cannot
    /// claim the tag by reusing the original workload ID.
    pub(crate) fn for_session(session_id: Uuid, owner: ImageOwner) -> Self {
        let ImageOwner {
            workload_id,
            task_epoch,
            launch_attempt,
        } = owner;
        let identity = format!("session/{session_id}/{workload_id}/{task_epoch}/{launch_attempt}");

        Self(Digest::of(identity.as_bytes()))
    }
}

impl DiskCache {
    /// Recover a clean exit after VM removal but before the workload released its slots.
    /// Only a flushed, stopped launch can have transferred its disk to this index.
    pub(in crate::images) fn retained(&self, session_id: Uuid, owner: ImageOwner) -> bool {
        self.saved
            .lock()
            .get(&owner.workload_id)
            .is_some_and(|(record, _)| {
                check_owner(record, session_id, owner).is_ok()
                    && matches!(record.state, LeaseState::Retained | LeaseState::Verified(_))
            })
    }

    /// Index saved disks by producing run so startup cleanup only sees VM leases.
    pub(super) fn restore_saved(&self, record: LeaseRecord, image: SavedImage) -> ImageResult<()> {
        if record.session.is_none() {
            return Err(ImageError::Verification("saved disk has no session".into()));
        }

        let run_id = record.owner.workload_id;
        if self.saved.lock().insert(run_id, (record, image)).is_some() {
            return Err(ImageError::Verification(
                "multiple saved disks for one run".into(),
            ));
        }

        Ok(())
    }

    /// Transfer the disk to the session after Firecracker exits. Recovery can repeat
    /// this if the daemon stopped before recording the VM's final state.
    pub(in crate::images) async fn retain(&self, id: Uuid, owner: ImageOwner) -> ImageResult<()> {
        if let Some((record, _)) = self.saved.lock().get(&owner.workload_id) {
            if record.id == id && record.owner == owner {
                return Ok(());
            }

            return Err(ImageError::Verification(
                "run already owns another disk".into(),
            ));
        }

        let image = self
            .application_lease(id, owner)
            .filter(|image| image.session_disk.is_some())
            .ok_or_else(|| ImageError::Verification("missing writable session disk".into()))?;

        let file = open_disk(&image.disk_path, image.allocated_bytes).await?;
        let mut permissions = file.metadata().await.map_err(cache_io)?.permissions();
        permissions.set_readonly(true);
        file.set_permissions(permissions).await.map_err(cache_io)?;
        file.sync_all().await.map_err(cache_io)?;
        sync_directory(&self.instances.join(id.to_string())).await?;

        let mut leases = self.leases.lock();
        let mut saved = self.saved.lock();
        let (record, _) = leases.get_mut(&id).ok_or(ImageError::Cancelled)?;
        if record.state != LeaseState::Writable
            || record.owner != owner
            || saved.contains_key(&owner.workload_id)
        {
            return Err(ImageError::Verification(
                "disk ownership changed during shutdown".into(),
            ));
        }

        self.store
            .set_state(record, LeaseState::Retained)
            .map_err(cache_io)?;
        saved.insert(
            owner.workload_id,
            (record.clone(), SavedImage::Available(image)),
        );
        leases.remove(&id);

        Ok(())
    }

    /// Hash after releasing the VM's slots. Holding the image prevents deletion while reading.
    pub(in crate::images) async fn verify(
        &self,
        session_id: Uuid,
        owner: ImageOwner,
    ) -> ImageResult<()> {
        let image = {
            let saved = self.saved.lock();
            let (record, image) = saved.get(&owner.workload_id).ok_or_else(unavailable)?;
            check_owner(record, session_id, owner)?;

            let SavedImage::Available(image) = image else {
                return Err(unavailable());
            };

            match record.state {
                LeaseState::Verified(_) => return Ok(()),
                LeaseState::Retained => {}
                _ => return Err(unavailable()),
            }

            // The runtime holds a reference until removal. A concurrent verifier
            // also holds one, so a retry cannot start a second hash of this disk.
            if image.is_shared() {
                return Err(ImageError::Capacity("session disk is still in use".into()));
            }

            image.clone()
        };

        let _permit = self
            .workers
            .permits
            .acquire()
            .await
            .map_err(|_| ImageError::Cancelled)?;
        let digest = file_digest(&image.disk_path, image.allocated_bytes).await?;

        let mut saved = self.saved.lock();
        let (record, _) = saved.get_mut(&owner.workload_id).ok_or_else(unavailable)?;
        if Some(record.id) != image.lease_id || record.state != LeaseState::Retained {
            return Err(unavailable());
        }

        self.store
            .set_state(record, LeaseState::Verified(digest))
            .map_err(cache_io)
    }

    /// Pin only a verified disk for the requested session and the same prepared image.
    pub(super) fn verified_disk(
        &self,
        session: &crate::images::SessionDisk,
        run_id: Uuid,
        base: &PreparedImage,
    ) -> ImageResult<(PreparedImage, String)> {
        let VerifiedDisk { image, digest, .. } = self.pin_saved_disk(session.session_id, run_id)?;
        let saved = image.session_disk.as_ref().ok_or_else(unavailable)?;
        if saved.volumes != session.volumes {
            return Err(ImageError::Verification(
                "replicated volume or generation changed since the last successful turn".into(),
            ));
        }

        if image.cache_entry != base.cache_entry || image.filesystem_uuid != base.filesystem_uuid {
            return Err(ImageError::Verification(
                "saved disk belongs to a different application image".into(),
            ));
        }

        Ok((image, digest))
    }

    /// Match the lease to the exact launch before export. A later attempt
    /// of the same workload may have a different disk.
    pub(crate) fn pin_session_snapshot(
        self: &Arc<Self>,
        session_id: Uuid,
        owner: ImageOwner,
    ) -> ImageResult<PinnedSnapshot> {
        let disk = self.pin_saved_disk(session_id, owner.workload_id)?;
        if disk.owner != owner {
            return Err(unavailable());
        }

        Ok(PinnedSnapshot {
            cache: self.clone(),
            source: SnapshotSource::for_session(session_id, disk.owner),
            disk,
        })
    }

    /// Acquire a reader while holding the same lock as discard. A run can be
    /// copied or exported only after verification has completed for this session.
    fn pin_saved_disk(&self, session_id: Uuid, run_id: Uuid) -> ImageResult<VerifiedDisk> {
        let saved = self.saved.lock();
        let (record, image) = saved.get(&run_id).ok_or_else(unavailable)?;
        let (LeaseState::Verified(digest), SavedImage::Available(image)) = (&record.state, image)
        else {
            return Err(unavailable());
        };

        if record.session.as_ref().map(|session| session.session_id) != Some(session_id) {
            return Err(unavailable());
        }

        if record.cache_key != image.cache_entry || image.lease_id != Some(record.id) {
            return Err(unavailable());
        }

        Ok(VerifiedDisk {
            owner: record.owner,
            image: image.clone(),
            digest: digest.clone(),
        })
    }

    /// Block new readers before deletion. Existing copies must finish before the session retries.
    pub(in crate::images) async fn discard(
        &self,
        session_id: Uuid,
        owner: ImageOwner,
    ) -> ImageResult<()> {
        let id = {
            let mut saved = self.saved.lock();
            let Some((record, image)) = saved.get_mut(&owner.workload_id) else {
                return Ok(());
            };

            check_owner(record, session_id, owner)?;
            if matches!(image, SavedImage::Available(disk) if disk.is_shared()) {
                return Err(ImageError::Capacity("saved disk is still in use".into()));
            }

            self.store
                .set_state(record, LeaseState::Preparing)
                .map_err(cache_io)?;
            record.id
        };

        self.remove_disk(id).await?;
        let mut saved = self.saved.lock();
        if saved
            .get(&owner.workload_id)
            .is_some_and(|(record, _)| record.id == id)
        {
            saved.remove(&owner.workload_id);
        }

        Ok(())
    }
}

/// Check the session and the exact launch before verifying or discarding a saved disk.
fn check_owner(record: &LeaseRecord, session_id: Uuid, owner: ImageOwner) -> ImageResult<()> {
    if record.owner != owner
        || record.session.as_ref().map(|session| session.session_id) != Some(session_id)
    {
        return Err(unavailable());
    }

    Ok(())
}

/// Keep missing and foreign disks indistinguishable to the requesting session.
fn unavailable() -> ImageError {
    ImageError::Verification("session disk is unavailable".into())
}
