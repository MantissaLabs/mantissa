//! Deliver voluntary address transfers before membership removal closes peer sessions.

use super::Topology;
use crate::network::snat::ownership::Handoff;
use anyhow::{Context, Result};
use mantissa_protocol::network::networks;
use std::time::Duration;
use tracing::warn;
use uuid::Uuid;

/// An unreachable member must not hold up an eviction.
const HANDOFF_TIMEOUT: Duration = Duration::from_secs(3);

impl Topology {
    /// Get the network capability before asking the local publisher to give up its ranges.
    async fn peer_networks(&self, peer: Uuid) -> Result<networks::Client> {
        let session = self
            .deps
            .registry
            .session_for_peer(peer)
            .await
            .context("peer unavailable")?;
        Ok(session
            .get_networks_request()
            .send()
            .promise
            .await?
            .get()?
            .get_networks()?)
    }

    /// Select a reachable survivor. Only the departing publisher decides which
    /// ranges it can transfer. A lost acknowledgement leaves its records durable.
    pub(super) async fn return_snat_before_leave(
        &self,
        peers: &[Uuid],
        incarnation: u64,
    ) -> Result<()> {
        if peers.is_empty()
            || !self
                .deps
                .network_registry
                .list_specs()?
                .iter()
                .any(|spec| !spec.snat_source_cidrs.is_empty())
        {
            return Ok(());
        }
        let Some(controller) = self.local.node.network_controller() else {
            return Ok(());
        };
        for &peer in peers {
            let Ok(Ok(networks)) =
                tokio::time::timeout(HANDOFF_TIMEOUT, self.peer_networks(peer)).await
            else {
                continue;
            };
            let result: Result<()> = async {
                let grants = controller.return_snat(peer, incarnation).await?;
                let mut request = networks.accept_snat_request();
                grants.write(request.get().init_handoff());
                tokio::time::timeout(HANDOFF_TIMEOUT, request.send().promise).await??;
                Ok(())
            }
            .await;
            return result
                .with_context(|| format!("return NodePort capacity to {peer} before leaving"));
        }
        anyhow::bail!("no reachable survivor could accept the NodePort address handoff")
    }

    /// Give a reachable evictee the same opportunity to withdraw as a member
    /// leaving on its own. Only its committed reply can release any capacity.
    pub(super) async fn request_snat_before_eviction(&self, node: Uuid, incarnation: u64) {
        let request = async {
            let networks = self.peer_networks(node).await?;
            let mut request = networks.return_snat_request();
            request.get().set_successor(self.local.node.id.as_bytes());
            request.get().set_incarnation(incarnation);
            let result = request.send().promise.await?;
            let grants = Handoff::read(result.get()?.get_handoff()?)?;
            self.deps.network_registry.snat.accept_returns(grants).await
        };
        match tokio::time::timeout(HANDOFF_TIMEOUT, request).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                warn!(target: "network", %node, "could not confirm NodePort address return: {error:#}")
            }
            Err(_) => warn!(target: "network", %node, "NodePort address return timed out"),
        }
    }
}
