use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use tokio::sync::RwLock;
use uuid::Uuid;

use super::{AgentController, AgentSessionSpecValue};
use crate::agents::types::AgentRunStatus;
use crate::images::{ImageOwner, SnapshotSource};
use crate::secrets::crypto::SecretKeyring;
use crate::server::registry_cluster::{ImportedImage, RegistryCluster};

/// The local admin capability authorizes publication and child submissions.
/// Peers can inspect replicated agent records without this access.
#[derive(Clone)]
pub(crate) struct SnapshotAccess {
    pub registry: Option<RegistryCluster>,
    pub keyring: Arc<RwLock<SecretKeyring>>,
}

impl AgentController {
    /// Authorize the session before looking up any registry content. A retry
    /// can recover a committed tag after close, but cannot export a new disk.
    pub(in crate::agents) async fn publish_snapshot(
        &self,
        publisher: Option<&SnapshotAccess>,
        session_id: Uuid,
        saved_run_id: Uuid,
        name: &str,
    ) -> Result<ImportedImage> {
        let publisher = publisher.context("snapshot publication requires a local admin session")?;
        let view = self.topology.active_cluster_view();
        let session = self.local_session(session_id)?;
        ensure!(
            session.bound_node_id.is_some(),
            "snapshot requires filesystem_lifetime session"
        );

        // The run survives disk cleanup. Use its launch identity to confirm
        // a retry even after a later turn has replaced the session's save.
        let owner = self.snapshot_owner(&session, saved_run_id)?;
        let source = SnapshotSource::for_session(session_id, owner);

        let registry = publisher
            .registry
            .as_ref()
            .context("cluster registry is unavailable")?;
        let destination = if name.is_empty() {
            format!("snapshots/agents:{saved_run_id}")
        } else {
            name.to_owned()
        };

        registry
            .publish_snapshot(view, &destination, source, async {
                check_current_save(&session, saved_run_id)?;
                let disk = self.images.pin_session_snapshot(session_id, owner).await?;

                // The session may have closed or started another turn while
                // we waited for the cache. Recheck before reading the disk.
                let current = self.local_session(session_id)?;
                check_current_save(&current, saved_run_id)?;

                ensure!(
                    self.topology.active_cluster_view() == view,
                    "cluster view changed"
                );

                let keyring = publisher.keyring.read().await.clone();
                disk.stage(keyring).await
            })
            .await
    }

    /// Check the caller's run against the session before consulting a tag.
    /// A retry must never confirm another session's publication.
    fn snapshot_owner(
        &self,
        session: &AgentSessionSpecValue,
        saved_run_id: Uuid,
    ) -> Result<ImageOwner> {
        let run = self
            .registry
            .get_run(saved_run_id)?
            .context("saved agent run is unavailable")?;
        ensure!(
            run.session_id == session.id && run.bound_node_id == session.bound_node_id,
            "saved run does not belong to this session on this node"
        );

        ensure!(
            run.status == AgentRunStatus::Succeeded,
            "only a successful agent run can produce a snapshot"
        );

        ensure!(
            run.id == saved_run_id && run.workload_id == Some(saved_run_id),
            "saved agent run has no matching workload"
        );

        Ok(run.image_owner())
    }
}

/// A failed turn can leave a usable save. Only the run that produced the
/// current disk can be the source of a new publication.
fn check_current_save(session: &AgentSessionSpecValue, run_id: Uuid) -> Result<()> {
    ensure!(session.is_idle(), "snapshot requires an idle agent session");

    ensure!(
        session.saved_run_id == Some(run_id),
        "agent session no longer has the requested saved run"
    );

    Ok(())
}
