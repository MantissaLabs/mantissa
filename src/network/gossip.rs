use crate::cluster::ClusterViewId;
use crate::gossip::Message;
use crate::network::controller::NetworkController;
use crate::network::registry::NetworkRegistry;
use crate::network::types::NetworkEvent;
use anyhow::{Result, anyhow};
use async_channel::{Receiver, Sender};
use tracing::warn;
use uuid::Uuid;

/// Handles dissemination and application of network specification gossip events.
#[derive(Clone)]
pub struct NetworkGossiper {
    registry: NetworkRegistry,
    controller: NetworkController,
    gossip_tx: Sender<Message>,
    gossip_rx: Receiver<Message>,
}

impl NetworkGossiper {
    /// Construct a gossip handler that applies incoming network events to the provided registry.
    pub fn new(
        registry: NetworkRegistry,
        controller: NetworkController,
        gossip_tx: Sender<Message>,
        gossip_rx: Receiver<Message>,
    ) -> Self {
        Self {
            registry,
            controller,
            gossip_tx,
            gossip_rx,
        }
    }

    /// Drive the inbound gossip loop, applying each deduplicated event to the local registry.
    pub async fn run(&self) {
        while let Ok(message) = self.gossip_rx.recv().await {
            let Message::Network { event, view, .. } = message else {
                continue;
            };

            if let Err(error) = self.apply_event(view, event).await {
                let view_rejected = matches!(
                    error.downcast_ref::<mantissa_store::error::Error>(),
                    Some(mantissa_store::error::Error::Io(error))
                        if error.kind() == std::io::ErrorKind::WouldBlock
                );
                if view_rejected {
                    tracing::debug!(target: "network", %view, "ignored network gossip: {error:#}");
                    continue;
                }

                warn!(target: "network", %view, "failed to apply network gossip: {error:#}");
            }
        }
    }

    /// Broadcast a network specification update to peer nodes.
    pub async fn broadcast(&self, view: ClusterViewId, event: NetworkEvent) -> Result<()> {
        let id = Uuid::new_v4();
        self.gossip_tx
            .send(Message::Network { id, event, view })
            .await
            .map_err(|e| anyhow!("failed to enqueue network gossip: {e}"))
    }

    /// Apply one received network event and schedule the follow-up local reconciliation work.
    ///
    /// Gossip only mutates the replicated registry; controller scheduling happens here so every
    /// peer converges its local kernel state after the registry write succeeds.
    async fn apply_event(&self, view: ClusterViewId, event: NetworkEvent) -> Result<()> {
        match event {
            NetworkEvent::Upsert(spec) => {
                let network_id = spec.id;
                let should_schedule = spec.is_deleted() || spec.realizes_on_all_nodes();
                self.registry.upsert_spec_in_view(spec, Some(view)).await?;
                if should_schedule {
                    self.controller.schedule_spec_change(network_id).await;
                }
            }
            NetworkEvent::PeerUpsert(state) => {
                let network_id = state.network_id;
                self.registry
                    .upsert_peer_state_in_view(state, Some(view))
                    .await?;
                self.controller.refresh_peer_membership(network_id).await;
            }
            NetworkEvent::PeerRemove(id) => {
                let network_id = self
                    .registry
                    .get_peer_state_by_id(id)?
                    .map(|state| state.network_id);
                self.registry
                    .remove_peer_state_in_view(id, Some(view))
                    .await?;
                if let Some(network_id) = network_id {
                    self.controller.refresh_peer_membership(network_id).await;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::ClusterId;
    use crate::network::types::{NetworkPeerState, NetworkPeerStateValue};
    use crate::server::headless::HeadlessNode;
    use mantissa_store::uuid_key::UuidKey;
    use std::collections::HashSet;
    use tokio::task::LocalSet;

    /// Holds an accepted parent update until split cleanup and checks that it cannot undo it.
    #[tokio::test]
    async fn queued_network_gossip_cannot_restore_a_peer_pruned_by_split() -> Result<()> {
        LocalSet::new()
            .run_until(Box::pin(async {
                let node = HeadlessNode::new_inproc().await?;
                let registry = &node.registries.networks;
                let (sender, receiver) = async_channel::bounded(4);
                let gossiper = NetworkGossiper::new(
                    registry.clone(),
                    node.controllers.networks.clone(),
                    sender,
                    receiver.clone(),
                );
                let parent = node.controllers.topology.active_cluster_view();
                let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), 1);
                let operation = Uuid::new_v4();
                let peer_id = Uuid::new_v4();
                let excluded = HashSet::from([peer_id]);
                let state = NetworkPeerStateValue::new(
                    Uuid::new_v4(),
                    peer_id,
                    "other-child",
                    NetworkPeerState::Ready,
                    None,
                );
                registry.upsert_peer_state(state.clone()).await?;
                gossiper
                    .broadcast(parent, NetworkEvent::PeerUpsert(state.clone()))
                    .await?;

                // Prune the peer while the parent view is still installed.
                let views = &node.stores.cluster_view;
                views.pause_split_view_writes(parent, operation)?;
                assert_eq!(
                    registry
                        .purge_local_peer_states_for_peers(&excluded)
                        .await?,
                    1
                );

                let Message::Network { view, event, .. } = receiver.recv().await? else {
                    panic!("expected the queued peer update");
                };
                gossiper
                    .apply_event(view, event.clone())
                    .await
                    .expect_err("split pause must block the queued update");
                assert!(registry.get_peer_state_by_id(state.id)?.is_none());

                // Installing the child clears the pause. The same update still belongs to the parent.
                views.install_cluster_transition(operation, child, &[parent], &excluded)?;
                node.controllers
                    .topology
                    .install_cluster_view(child, excluded);
                gossiper
                    .apply_event(view, event)
                    .await
                    .expect_err("child view must reject the queued update");
                gossiper
                    .apply_event(parent, NetworkEvent::PeerRemove(state.id))
                    .await
                    .expect_err("child view must reject a queued removal too");

                assert!(registry.get_peer_state_by_id(state.id)?.is_none());
                let (_, tombstones) = node.stores.network_peers.load_all_regs()?;
                assert!(
                    !tombstones
                        .iter()
                        .any(|(key, _)| *key == UuidKey::from(state.id))
                );

                // The child can still save a current update from one of its own peers.
                let retained = NetworkPeerStateValue::new(
                    state.network_id,
                    Uuid::new_v4(),
                    "retained-peer",
                    NetworkPeerState::Ready,
                    None,
                );
                gossiper
                    .apply_event(child, NetworkEvent::PeerUpsert(retained.clone()))
                    .await?;
                assert!(registry.get_peer_state_by_id(retained.id)?.is_some());

                Ok(())
            }))
            .await
    }
}
