use std::path::PathBuf;
use std::sync::{Arc, Weak};

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::images::leases::{ImageOwner, LeaseRecord, LeaseState, SessionDisk};
use crate::images::preparation::Request;
use crate::images::{ImageError, ImageResult};
use crate::runtime::records::PreparedImage;

use super::{DiskCache, Metadata, cache_io, read_json, sync_directory, write_json};

/// Keeps the source reserved until the worker has finished reading it.
struct CopySource {
    image: PreparedImage,
    digest: String,
}

impl DiskCache {
    /// Runtime recovery calls this before admission, when no launch can still be acquiring a lease.
    /// A VM cannot exist without a saved runtime record that protects its private disk here.
    pub(in crate::images) async fn release_orphans(
        &self,
        owned: &std::collections::BTreeSet<Uuid>,
    ) -> ImageResult<()> {
        let orphaned = self
            .leases
            .lock()
            .keys()
            .filter(|id| !owned.contains(id))
            .copied()
            .collect::<Vec<_>>();

        for id in orphaned {
            self.release(id).await?;
        }

        Ok(())
    }

    /// Prepares a writable disk for one launch and handles cleanup if the caller cancels.
    pub async fn private_copy(
        self: &Arc<Self>,
        owner: ImageOwner,
        base: &PreparedImage,
        session: Option<SessionDisk>,
        cancellation: &CancellationToken,
    ) -> ImageResult<PreparedImage> {
        let permit = self
            .waiters
            .clone()
            .try_acquire_owned()
            .map_err(|_| ImageError::Capacity("image copy queue is full".into()))?;

        let copy_lock = self.copy_lock(owner);
        let cancellation = cancellation.child_token();
        let guard = cancellation.clone().drop_guard();
        let cache = self.clone();
        let base = base.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();

        // The copy task owns cleanup for a new disk until the caller acknowledges receipt.
        let (acknowledge, acknowledgment) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let _permit = permit;

            // A retry of this launch must wait until the caller accepts its disk or cleanup ends.
            // Other launches can use the preparation pool at the same time.
            let _copy_guard = tokio::select! {
                _ = cancellation.cancelled() => {
                    let _ = sender.send(Err(ImageError::Cancelled));
                    return;
                },
                copy = copy_lock.lock_owned() => copy,
            };

            let result = cache
                .private_copy_inner(owner, &base, session, &cancellation)
                .await;
            let new_lease_id = match &result {
                Ok((image, true)) => image.lease_id,
                _ => None,
            };

            let delivered = sender.send(result.map(|(image, _)| image)).is_ok();
            if delivered && acknowledgment.await.is_ok() {
                return;
            }

            if let Some(lease_id) = new_lease_id {
                let _ = cache.release(lease_id).await;
            }
        });

        let result = receiver.await.map_err(|_| ImageError::Cancelled)?;
        guard.disarm();
        let _ = acknowledge.send(());

        result
    }

    /// Shares one lock per launch while its callers still hold image copy permits.
    pub(super) fn copy_lock(&self, owner: ImageOwner) -> Arc<tokio::sync::Mutex<()>> {
        let mut locks = self.copy_locks.lock();
        if let Some(lock) = locks.get(&owner).and_then(Weak::upgrade) {
            return lock;
        }

        // Permit holders bound the number of live locks. Remove old entries before adding more.
        if locks.len() >= self.configuration.max_waiters {
            locks.retain(|_, lock| lock.strong_count() != 0);
        }

        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(owner, Arc::downgrade(&lock));

        lock
    }

    /// Selects the exact source requested at admission. A missing save must fail the launch.
    async fn copy_source(
        &self,
        base: &PreparedImage,
        session: Option<&SessionDisk>,
    ) -> ImageResult<CopySource> {
        if let Some(session) = session
            && let Some(run_id) = session.restore_run_id
        {
            let (image, digest) = self.verified_disk(session, run_id, base)?;
            return Ok(CopySource { image, digest });
        }

        let metadata: Metadata = read_json(&base.disk_path.with_file_name("metadata.json")).await?;

        Ok(CopySource {
            image: base.clone(),
            digest: metadata.disk_digest,
        })
    }

    /// Allocates a separate writable inode and records ownership before a runtime can receive it.
    async fn private_copy_inner(
        self: &Arc<Self>,
        owner: ImageOwner,
        base: &PreparedImage,
        session: Option<SessionDisk>,
        cancellation: &CancellationToken,
    ) -> ImageResult<(PreparedImage, bool)> {
        if let Some((record, image)) = self
            .leases
            .lock()
            .values()
            .find(|(record, _)| record.owner == owner)
        {
            if record.state != LeaseState::Writable
                || record.cache_key != base.cache_entry
                || record.session.as_deref() != session.as_ref()
            {
                return Err(ImageError::Verification(
                    "launch already owns a different or incomplete disk".into(),
                ));
            }

            return Ok((image.clone(), false));
        }

        if self.saved.lock().contains_key(&owner.workload_id) {
            return Err(ImageError::Verification(
                "run already has a saved disk".into(),
            ));
        }

        let source = self.copy_source(base, session.as_ref()).await?;
        let reservation = self.reserve(base.allocated_bytes).await?;
        let id = Uuid::new_v4();
        let path = self.instances.join(id.to_string());
        let session = session.map(Arc::new);
        let record = LeaseRecord {
            id,
            owner,
            cache_key: base.cache_entry.clone(),
            disk_bytes: base.allocated_bytes,
            session: session.clone(),
            state: LeaseState::Preparing,
        };
        self.store.put(&record).map_err(cache_io)?;
        let image = base.private_copy(id, session, path.join("application.ext4"), reservation);
        self.leases.lock().insert(id, (record, image.clone()));

        let result = async {
            tokio::fs::create_dir(&path).await.map_err(cache_io)?;
            let input = path.join("input");
            let output = path.join("output");
            tokio::fs::create_dir(&input).await.map_err(cache_io)?;
            tokio::fs::create_dir(&output).await.map_err(cache_io)?;

            let request = Request {
                layers: Vec::new(),
                max_expanded_bytes: 0,
                max_inodes: 0,
                disk_bytes: base.allocated_bytes,
                disk_inodes: 0,
                filesystem_uuid: base.filesystem_uuid.clone(),
                umoci: PathBuf::new(),
                mke2fs: PathBuf::new(),
            };
            write_json(&input.join("request.json"), &request).await?;

            let _worker = tokio::select! {
                _ = cancellation.cancelled() => return Err(ImageError::Cancelled),
                permit = self.workers.permits.clone().acquire_owned() => permit.map_err(|_| ImageError::Cancelled)?,
            };
            let result: serde_json::Value = self
                .workers
                .run(
                    "copy",
                    &input,
                    &output,
                    source.image.disk_path.parent(),
                    cancellation,
                )
                .await?;

            if result.get("digest").and_then(serde_json::Value::as_str)
                != Some(source.digest.as_str())
            {
                return Err(ImageError::Verification(
                    "private disk differs from its verified source".into(),
                ));
            }

            tokio::fs::rename(output.join("application.ext4"), &image.disk_path)
                .await
                .map_err(cache_io)?;
            tokio::fs::remove_dir_all(input).await.map_err(cache_io)?;
            tokio::fs::remove_dir_all(output).await.map_err(cache_io)?;
            sync_directory(&path).await?;
            sync_directory(&self.instances).await?;

            let mut leases = self.leases.lock();
            let (record, _) = leases.get_mut(&id).ok_or(ImageError::Cancelled)?;
            self.store.set_state(record, LeaseState::Writable).map_err(cache_io)?;

            Ok((image, true))
        }
        .await;

        if result.is_err() {
            let _ = self.release(id).await;
        }

        result
    }

    /// Release only VM leases. An old runtime record can still name a disk
    /// that already belongs to the session.
    pub async fn release(&self, id: Uuid) -> ImageResult<()> {
        {
            let mut leases = self.leases.lock();
            let Some((record, _)) = leases.get_mut(&id) else {
                return Ok(());
            };

            self.store
                .set_state(record, LeaseState::Preparing)
                .map_err(cache_io)?;
        }

        self.remove_disk(id).await?;
        self.leases.lock().remove(&id);

        Ok(())
    }

    /// Keep the lease until deletion is durable so recovery can retry interrupted cleanup.
    pub(super) async fn remove_disk(&self, id: Uuid) -> ImageResult<()> {
        let path = self.instances.join(id.to_string());
        match tokio::fs::remove_dir_all(path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(cache_io(error)),
        }
        sync_directory(&self.instances).await?;
        self.store.remove(id).map_err(cache_io)
    }
}
