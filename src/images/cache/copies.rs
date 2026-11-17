use std::path::PathBuf;
use std::sync::Arc;

use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use crate::images::leases::{ImageOwner, LeaseRecord};
use crate::images::preparation::Request;
use crate::images::{ImageError, ImageResult};
use crate::runtime::records::PreparedImage;

use super::{DiskCache, Metadata, cache_io, read_json, sync_directory, write_json};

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

    /// Owns copy cancellation until the isolated worker exits and its staging files are removed.
    pub async fn private_copy(
        self: &Arc<Self>,
        owner: ImageOwner,
        base: &PreparedImage,
        cancellation: &CancellationToken,
    ) -> ImageResult<PreparedImage> {
        let permit = self
            .waiters
            .clone()
            .try_acquire_owned()
            .map_err(|_| ImageError::Capacity("image copy queue is full".into()))?;

        let cancellation = cancellation.child_token();
        let guard = cancellation.clone().drop_guard();
        let cache = self.clone();
        let base = base.clone();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        // Keep cleanup ownership until the caller receives the disk, including completed copies.
        let (accepted, acceptance) = tokio::sync::oneshot::channel();

        tokio::spawn(async move {
            let _permit = permit;
            // A retry cannot adopt this disk while the first delivery still owns cancellation cleanup.
            let _copy = tokio::select! {
                _ = cancellation.cancelled() => {
                    let _ = sender.send(Err(ImageError::Cancelled));
                    return;
                },
                copy = cache.copies.clone().lock_owned() => copy,
            };

            let result = cache.private_copy_inner(owner, &base, &cancellation).await;
            let new_copy = result
                .as_ref()
                .ok()
                .and_then(|(image, created)| created.then_some(image.lease_id).flatten());
            if (sender.send(result.map(|(image, _)| image)).is_err() || acceptance.await.is_err())
                && let Some(id) = new_copy
            {
                let _ = cache.release(id).await;
            }
        });

        let result = receiver.await.map_err(|_| ImageError::Cancelled)?;
        guard.disarm();
        let _ = accepted.send(());

        result
    }

    /// Allocates a separate writable inode and records ownership before a runtime can receive it.
    async fn private_copy_inner(
        self: &Arc<Self>,
        owner: ImageOwner,
        base: &PreparedImage,
        cancellation: &CancellationToken,
    ) -> ImageResult<(PreparedImage, bool)> {
        if let Some(image) = self.leases.lock().values().find_map(|(record, image)| {
            (record.ready && record.owner == owner && record.cache_key == base.cache_entry)
                .then(|| image.clone())
        }) {
            return Ok((image, false));
        }

        let reservation = self.reserve(base.allocated_bytes).await?;
        let id = Uuid::new_v4();
        let path = self.instances.join(id.to_string());
        let record = LeaseRecord {
            id,
            owner,
            cache_key: base.cache_entry.clone(),
            disk_bytes: base.allocated_bytes,
            ready: false,
        };
        self.store.put(&record).map_err(cache_io)?;
        let image = base.private_copy(id, path.join("application.ext4"), reservation);
        self.leases
            .lock()
            .insert(id, (record.clone(), image.clone()));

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
                filesystem_uuid: String::new(),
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
                    base.disk_path.parent(),
                    cancellation,
                )
                .await?;

            let metadata: Metadata =
                read_json(&base.disk_path.with_file_name("metadata.json")).await?;
            if result.get("digest").and_then(serde_json::Value::as_str)
                != Some(metadata.disk_digest.as_str())
            {
                return Err(ImageError::Verification(
                    "private disk differs from its verified base".into(),
                ));
            }

            tokio::fs::rename(output.join("application.ext4"), &image.disk_path)
                .await
                .map_err(cache_io)?;
            tokio::fs::remove_dir_all(input).await.map_err(cache_io)?;
            tokio::fs::remove_dir_all(output).await.map_err(cache_io)?;
            sync_directory(&path).await?;

            self.store
                .put(&LeaseRecord {
                    ready: true,
                    ..record.clone()
                })
                .map_err(cache_io)?;
            if let Some((record, _)) = self.leases.lock().get_mut(&id) {
                record.ready = true;
            }

            Ok((image, true))
        }
        .await;

        if result.is_err() {
            let _ = self.release(id).await;
        }

        result
    }

    /// Deletes an exited launch's writable disk before releasing its durable base reference.
    pub async fn release(&self, id: Uuid) -> ImageResult<()> {
        let record = self
            .leases
            .lock()
            .get(&id)
            .map(|(record, _)| record.clone());
        if let Some(mut record) = record {
            record.ready = false;
            self.store.put(&record).map_err(cache_io)?;
            if let Some((saved, _)) = self.leases.lock().get_mut(&id) {
                saved.ready = false;
            }
        }

        let path = self.instances.join(id.to_string());
        match tokio::fs::remove_dir_all(path).await {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(cache_io(error)),
        }
        sync_directory(&self.instances).await?;
        self.store.remove(id).map_err(cache_io)?;
        self.leases.lock().remove(&id);

        Ok(())
    }
}
