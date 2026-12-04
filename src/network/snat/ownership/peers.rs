//! Obtain more space from a reachable owner after the publisher spends its local share.

use super::{Grant, Ownership, domain};
use crate::network::types::NetworkSpecValue;
use crate::registry::Registry;
use anyhow::{Result, ensure};
use std::time::Duration;
use uuid::Uuid;

impl Ownership {
    /// Allocate locally first. Ask the largest reachable owners for a share if needed.
    pub(crate) async fn acquire_source(
        &self,
        peers: &Registry,
        spec: &NetworkSpecValue,
        ordinal: u64,
    ) -> Result<Option<Grant>> {
        if self.departing(peers)? {
            return Ok(None);
        }
        let local = *self.store.local_actor();
        let incarnation = peers
            .peer_value_unscoped(local)
            .map_or(0, |peer| peer.membership.incarnation);
        if let Some(grant) = self.issue(spec, local, ordinal, incarnation).await? {
            return Ok(Some(grant));
        }

        let candidates = peers.known_peers()?;
        let health = peers.health_monitor().snapshot();
        let mut donors = Vec::new();
        let start = {
            let mut index = self.index.lock().await;
            let overlay = self.overlay(&mut index, spec)?;
            for id in candidates {
                if health.get(&id) == Some(&mantissa_health::Status::Down) {
                    continue;
                }
                let spare = overlay
                    .pool
                    .owned(id)
                    .filter(|range| range.available())
                    .map(|range| super::number(range.last) - super::number(range.first))
                    .max();
                if let Some(size) = spare {
                    let confirmed_alive = health.get(&id) == Some(&mantissa_health::Status::Alive);
                    let distance = id.as_u128() ^ local.as_u128();
                    donors.push((!confirmed_alive, std::cmp::Reverse(size), distance, id));
                }
            }
            index.next_donor.get(&spec.id).copied().unwrap_or_default()
        };
        if donors.is_empty() {
            return Ok(None);
        }
        donors.sort_unstable();
        let start = start % donors.len();
        donors.rotate_left(start);

        // A partition can make many peers unreachable at once. Limit the time
        // spent holding the overlay lock and resume with the next donor on retry.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        for (offset, (_, _, _, donor)) in donors.into_iter().enumerate() {
            let request = request_grant(peers, donor, spec, local, ordinal, incarnation);
            let grant = match tokio::time::timeout_at(deadline, request).await {
                Ok(Ok(Some(grant))) => grant,
                Ok(_) => continue,
                Err(_) => {
                    self.index
                        .lock()
                        .await
                        .next_donor
                        .insert(spec.id, start + offset + 1);
                    return Ok(None);
                }
            };
            ensure!(
                grant.network == spec.id
                    && grant.domain == domain(spec)
                    && grant.issuer == donor
                    && grant.holder == local
                    && grant.ordinal == ordinal
                    && grant.incarnation == incarnation
                    && !grant.published,
                "unexpected NodePort transfer from {donor}"
            );
            let mut index = self.index.lock().await;
            self.save(&mut index, &grant).await?;
            drop(index);

            if let Some(source) = self.issue(spec, local, ordinal, incarnation).await? {
                return Ok(Some(source));
            }
        }
        Ok(None)
    }
}

/// Use the authenticated network session to request a share of one overlay.
async fn request_grant(
    peers: &Registry,
    donor: Uuid,
    spec: &NetworkSpecValue,
    holder: Uuid,
    ordinal: u64,
    incarnation: u64,
) -> Result<Option<Grant>> {
    let Some(session) = peers.session_for_peer(donor).await else {
        return Ok(None);
    };
    let response = session.get_networks_request().send().promise.await?;
    let mut request = response.get()?.get_networks()?.grant_snat_request();
    let mut params = request.get();
    params.set_network(spec.id.as_bytes());
    params.set_domain(domain(spec).as_bytes());
    params.set_holder(holder.as_bytes());
    params.set_ordinal(ordinal);
    params.set_incarnation(incarnation);

    let response = request.send().promise.await?;
    let result = response.get()?;
    if !result.has_grant() {
        return Ok(None);
    }
    Grant::read(result.get_grant()?).map(Some)
}
