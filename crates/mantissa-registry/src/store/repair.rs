use std::io;

use redb::ReadableTable;
use tempfile::NamedTempFile;
use tokio::io::{AsyncRead, AsyncReadExt};

use super::{ContentStore, MEMBERS, file_digest, sync_directory};
use crate::{Digest, Error, Result};

struct RepairReservation {
    store: ContentStore,
    bytes: u64,
}

impl ContentStore {
    /// Replaces an indexed file only after checking the replacement's size and digest.
    /// Existing repository links and open readers keep their original file handles.
    pub async fn restore_blob(
        &self,
        repository: &str,
        digest: Digest,
        mut incoming: impl AsyncRead + Unpin,
    ) -> Result<()> {
        let size = self
            .blob_size(repository, digest)?
            .ok_or(Error::ManifestBlobUnknown)?;
        let transfer = self.transfer()?;
        let reservation = self.reserve_repair(size)?;

        let staged = NamedTempFile::new_in(&self.0.staging)?;
        let mut file = tokio::fs::File::from_std(staged.reopen()?);
        let written = tokio::io::copy(&mut (&mut incoming).take(size), &mut file).await?;
        if written != size {
            return Err(Error::SizeMismatch);
        }
        if incoming.read(&mut [0]).await? != 0 {
            return Err(Error::SizeMismatch);
        }
        file.sync_all().await?;
        drop(file);

        let store = self.clone();
        let repository = repository.to_owned();
        tokio::task::spawn_blocking(move || {
            let _transfer = transfer;
            let _reservation = reservation;
            store.install_repaired_blob(&repository, digest, size, staged)
        })
        .await
        .map_err(io::Error::other)?
    }

    /// Charges the temporary copy against available disk space while keeping repository quota intact.
    fn reserve_repair(&self, bytes: u64) -> Result<RepairReservation> {
        let mut state = self.0.reservations.lock();
        self.require_disk_space(state.bytes, bytes)?;
        state.bytes += bytes;

        Ok(RepairReservation {
            store: self.clone(),
            bytes,
        })
    }

    /// Publishes verified bytes while the store still records the original repository member.
    fn install_repaired_blob(
        &self,
        repository: &str,
        digest: Digest,
        size: u64,
        mut staged: NamedTempFile,
    ) -> Result<()> {
        if file_digest(staged.as_file_mut())? != digest {
            return Err(Error::DigestMismatch);
        }

        // Serialize the rename with uploads and changes to repository membership.
        let write = self.0.database.begin_write()?;
        let members = write.open_table(MEMBERS)?;
        let indexed_size = members
            .get((repository, digest.0))?
            .map(|entry| entry.value());
        if indexed_size != Some(size) {
            return Err(Error::ManifestBlobUnknown);
        }

        staged
            .persist(self.blob_path(digest))
            .map_err(|error| error.error)?;
        sync_directory(&self.0.blobs)?;
        sync_directory(&self.0.staging)?;

        Ok(())
    }
}

impl Drop for RepairReservation {
    /// Returns disk space to the shared budget when a repair finishes or is abandoned.
    fn drop(&mut self) {
        self.store.0.reservations.lock().bytes -= self.bytes;
    }
}
