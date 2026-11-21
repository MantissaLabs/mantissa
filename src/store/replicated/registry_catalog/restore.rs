use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::Ordering;
use uuid::Uuid;

use super::{CatalogError, RegistryCatalog, Result};
use crate::cluster::ClusterViewId;
use crate::store::replicated::peers::PeersStore;
use crate::topology::peers::PeerValue;

const RESTORE_MARKER: &str = "restore-pending";

/// Starts registry recovery before the restored daemon opens any listeners.
pub fn mark_registry_restore(state_dir: &Path) -> io::Result<()> {
    let database = state_dir.join("state.redb");
    if !database.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "restore the state database before starting registry recovery",
        ));
    }

    let catalog = database.with_extension("registry-catalog");
    if !catalog.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "restore the registry catalog directory before starting registry recovery",
        ));
    }
    let marker = catalog.join(RESTORE_MARKER);
    match File::create_new(marker) {
        Ok(file) => file.sync_all()?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    File::open(catalog)?.sync_all()
}

impl RegistryCatalog {
    /// Saves backup membership before a restored node can see any newly joined peers.
    pub(crate) fn remember_restore_peers(&self, peers: &PeersStore) -> Result<()> {
        if !self.recovery_pending() {
            return Ok(());
        }

        let bytes = fs::read(self.state.path.join(RESTORE_MARKER))?;
        let backed_up_peers = if bytes.is_empty() {
            let (registers, _) = peers.load_all_regs()?;
            let mut members = BTreeSet::new();
            for (key, register) in registers {
                let node = key.to_uuid();
                if node == self.state.node || !self.state.view.includes_node(&node) {
                    continue;
                }
                if PeerValue::select_reg(&register).is_some_and(|peer| peer.is_active()) {
                    members.insert(node);
                }
            }
            save_restore_peers(&self.state.path, &members)?;

            members
        } else {
            serde_json::from_slice(&bytes).map_err(io::Error::other)?
        };
        let _ = self.state.backed_up_peers.set(backed_up_peers);

        Ok(())
    }

    /// Requires a member known to the backup before trusting the cluster's registry history.
    pub(crate) fn has_original_restore_peer(&self, current: &[Uuid]) -> bool {
        let Some(original) = self.state.backed_up_peers.get() else {
            return false;
        };

        current.iter().any(|peer| original.contains(peer))
    }

    /// Hides the restored registry from pulls and peer sync until current deletion records arrive.
    pub(crate) fn recovery_pending(&self) -> bool {
        self.state.recovery_pending.load(Ordering::Acquire)
    }

    /// Reopens serving only after the caller verifies current catalog records and local files.
    pub(crate) fn finish_restore(&self, view: ClusterViewId) -> Result<()> {
        self.state
            .view
            .while_current(view, || {
                match fs::remove_file(self.state.path.join(RESTORE_MARKER)) {
                    Ok(()) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error),
                }
                File::open(&self.state.path)?.sync_all()?;
                self.state.recovery_pending.store(false, Ordering::Release);

                Ok(())
            })
            .ok_or(CatalogError::View)??;

        Ok(())
    }
}

/// Replaces the restore marker with the original peer set without leaving a partially written file.
pub(crate) fn save_restore_peers(catalog: &Path, peers: &BTreeSet<Uuid>) -> io::Result<()> {
    let mut temporary = tempfile::NamedTempFile::new_in(catalog)?;
    let bytes = serde_json::to_vec(peers).map_err(io::Error::other)?;
    temporary.write_all(&bytes)?;
    temporary.as_file().sync_all()?;
    temporary
        .persist(catalog.join(RESTORE_MARKER))
        .map_err(|error| error.error)?;
    File::open(catalog)?.sync_all()
}

/// Restores the serving pause even if a daemon restarts halfway through recovery.
pub(super) fn has_restore_marker(catalog: &Path) -> io::Result<bool> {
    match fs::metadata(catalog.join(RESTORE_MARKER)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}
