use std::collections::BTreeSet;
use std::time::Duration;

use anyhow::{Context, anyhow};
use mantissa_protocol::topology::topology;
use uuid::Uuid;

use crate::cluster::ClusterViewId;
use crate::cluster::operations::ClusterOperationRecord;
use crate::server::registry_cluster::RegistryMergeMember;
use crate::store::replicated::registry_catalog::MAX_REGISTRY_SNAPSHOT_BYTES;
use crate::topology::Topology;

const PREPARE_TIMEOUT: Duration = Duration::from_secs(60);

impl Topology {
    /// Stages the reconciled registry on both views before the source can publish Prepared.
    pub(in crate::topology) async fn prepare_registry_for_merge(
        &self,
        operation: &ClusterOperationRecord,
    ) -> anyhow::Result<bool> {
        let view = self.active_cluster_view();
        if self.runtime.registry_cluster.get().is_none() {
            let repositories = self.registry_catalog().transition_repositories(view)?;
            anyhow::ensure!(
                repositories.is_empty(),
                "registry storage is unavailable for {repositories:?}"
            );
            return Ok(true);
        }

        let [source] = operation.source_views.as_slice() else {
            return Err(anyhow!("registry merge must name one source view"));
        };
        let [destination] = operation.target_views.as_slice() else {
            return Err(anyhow!("registry merge must name one destination view"));
        };
        if view != *source {
            return Ok(false);
        }

        let source_count = self.registry_merge_node_count(*source)?;
        if source_count.actor_node_id != self.local.node.id {
            return Ok(false);
        }

        let deadline = tokio::time::Instant::now() + PREPARE_TIMEOUT;
        tokio::time::timeout_at(
            deadline,
            self.stage_registry_merge_views(operation.id, *source, *destination),
        )
        .await
        .context("registry merge preparation timed out")??;

        Ok(true)
    }

    /// Collects both complete views before choosing a catalog or writing any merge plan.
    async fn stage_registry_merge_views(
        &self,
        operation: Uuid,
        source: ClusterViewId,
        destination: ClusterViewId,
    ) -> anyhow::Result<()> {
        let mut guests = BTreeSet::new();
        let source_catalog = self
            .collect_registry_merge_view(source, operation, &mut guests)
            .await?;
        let destination_catalog = self
            .collect_registry_merge_view(destination, operation, &mut guests)
            .await?;
        anyhow::ensure!(
            guests.len() <= 1,
            "registry merge has conflicting Firecracker guest selections {guests:?}"
        );

        let merged = source_catalog.catalog.merge(destination_catalog.catalog)?;
        let bytes = serde_json::to_vec(&merged)?;
        anyhow::ensure!(
            bytes.len() <= MAX_REGISTRY_SNAPSHOT_BYTES,
            "the merged registry catalog exceeds the transfer limit"
        );
        for (view, members) in [
            (source, source_catalog.members),
            (destination, destination_catalog.members),
        ] {
            for node in members {
                self.stage_registry_merge_member(node, view, operation, &bytes)
                    .await
                    .with_context(|| format!("stage the registry merge on node {node}"))?;
            }
        }

        Ok(())
    }

    /// Requires every active member of one view to agree on its registry and exact membership.
    async fn collect_registry_merge_view(
        &self,
        view: ClusterViewId,
        operation: Uuid,
        guests: &mut BTreeSet<String>,
    ) -> anyhow::Result<RegistryMergeMember> {
        let count = self.registry_merge_node_count(view)?;
        let first = self
            .wait_for_registry_merge_member(count.actor_node_id, view, operation)
            .await?;
        anyhow::ensure!(
            first.members.contains(&count.actor_node_id),
            "registry merge member is outside {view}"
        );
        anyhow::ensure!(
            first.members.len() == count.node_count as usize,
            "registry merge observed a different member count for {view}"
        );
        if let Some(guest) = &first.guest {
            guests.insert(guest.clone());
        }
        for node in first
            .members
            .iter()
            .copied()
            .filter(|node| *node != count.actor_node_id)
        {
            let peer = self
                .wait_for_registry_merge_member(node, view, operation)
                .await?;
            anyhow::ensure!(
                peer.members == first.members,
                "node {node} disagrees on membership of {view}"
            );
            anyhow::ensure!(
                peer.catalog == first.catalog,
                "node {node} disagrees on the registry catalog for {view}"
            );
            if let Some(guest) = peer.guest {
                guests.insert(guest);
            }
        }

        Ok(first)
    }

    /// Gives each member time to receive the proposed merge through normal topology sync.
    async fn wait_for_registry_merge_member(
        &self,
        node: Uuid,
        view: ClusterViewId,
        operation: Uuid,
    ) -> anyhow::Result<RegistryMergeMember> {
        loop {
            if let Some(snapshot) = self
                .read_registry_merge_member(node, view, operation)
                .await
                .with_context(|| format!("prepare registry merge on node {node}"))?
            {
                return Ok(snapshot);
            }

            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Requests a snapshot from the member's own view through the topology capability.
    async fn read_registry_merge_member(
        &self,
        node: Uuid,
        view: ClusterViewId,
        operation: Uuid,
    ) -> anyhow::Result<Option<RegistryMergeMember>> {
        if node == self.local.node.id {
            return self.local_registry_merge_snapshot(view, operation).await;
        }
        let topology = self.registry_merge_peer(node).await?;
        let mut request = topology.prepare_registry_merge_request();
        let mut input = request.get();
        input.set_operation(operation.as_bytes());
        view.write_capnp(input.init_view());
        let response = request.send().promise.await?;
        let bytes = response.get()?.get_snapshot()?;
        if bytes.is_empty() {
            return Ok(None);
        }
        anyhow::ensure!(
            bytes.len() <= MAX_REGISTRY_SNAPSHOT_BYTES,
            "registry snapshot from node {node} exceeds the transfer limit"
        );

        Ok(Some(serde_json::from_slice(bytes)?))
    }

    /// Saves the same checked catalog locally on every member before asking topology to commit.
    async fn stage_registry_merge_member(
        &self,
        node: Uuid,
        view: ClusterViewId,
        operation: Uuid,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        if node == self.local.node.id {
            return self
                .stage_local_registry_merge(view, operation, bytes)
                .await;
        }
        let topology = self.registry_merge_peer(node).await?;
        let mut request = topology.stage_registry_merge_request();
        let mut input = request.get();
        input.set_operation(operation.as_bytes());
        input.set_snapshot(bytes);
        view.write_capnp(input.init_view());
        request.send().promise.await?;

        Ok(())
    }

    /// Uses an authenticated topology session because the merge spans two live views.
    async fn registry_merge_peer(&self, node: Uuid) -> anyhow::Result<topology::Client> {
        let session = self
            .deps
            .registry
            .session_for_peer_unscoped(node)
            .await
            .with_context(|| format!("could not reach merge member {node}"))?;

        Ok(session
            .get_topology_request()
            .send()
            .pipeline
            .get_topology())
    }

    /// Rejects stale lineage counts before using a member as a merge representative.
    fn registry_merge_node_count(
        &self,
        view: ClusterViewId,
    ) -> anyhow::Result<crate::store::replicated::cluster_views::ClusterNodeCountRecord> {
        let count = self
            .stores
            .cluster_view_store
            .winning_cluster_node_count_for(view.cluster_id)?
            .with_context(|| format!("merge view {view} has no node count"))?;
        anyhow::ensure!(
            count.source_view == view,
            "node count for {view} belongs to {}",
            count.source_view
        );

        Ok(count)
    }

    /// Prepares this node only when its active registry can verify the durable merge intent.
    pub(in crate::topology) async fn local_registry_merge_snapshot(
        &self,
        view: ClusterViewId,
        operation: Uuid,
    ) -> anyhow::Result<Option<RegistryMergeMember>> {
        let registry = self
            .runtime
            .registry_cluster
            .get()
            .context("registry storage is unavailable")?;

        registry.prepare_registry_merge(view, operation).await
    }

    /// Persists the merge plan on this node while its current view still serves the original catalog.
    pub(in crate::topology) async fn stage_local_registry_merge(
        &self,
        view: ClusterViewId,
        operation: Uuid,
        bytes: &[u8],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            bytes.len() <= MAX_REGISTRY_SNAPSHOT_BYTES,
            "registry merge catalog exceeds the transfer limit"
        );
        let registry = self
            .runtime
            .registry_cluster
            .get()
            .context("registry storage is unavailable")?;

        registry.stage_registry_merge(view, operation, bytes).await
    }
}
