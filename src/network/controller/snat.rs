//! Coordinate an ownership change with publication under the overlay's realization lock.

use super::NetworkController;
use crate::network::snat::ownership::{Admission, Handoff};
use crate::network::types::{NetworkDriver, NetworkSpecValue};
use anyhow::{Result, ensure};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;
use uuid::Uuid;

impl NetworkController {
    /// Stop the source endpoint before reading its outstanding waits. After a
    /// daemon restart the saved flow map can still contain translations.
    async fn stop_snat_publication(&self, network: Uuid) -> Result<BTreeMap<IpAddr, u64>> {
        #[cfg(target_os = "linux")]
        {
            let publisher = &self.inner.publisher_addresses;
            if self.inner.provisioner.supports_resolver_bind() {
                let manager = self.nodeport_manager();

                // The in-memory endpoint list starts empty after a restart. Revoke
                // surviving sockets before reading the saved map for delayed replies.
                manager.set_source_endpoint(network, None).await;
                manager
                    .sync_ports(network, &[], &self.inner.service_registry)
                    .await?;
                publisher.recover().await?;
                publisher.withdraw(network).await?;
                self.forget_snat_addresses(network).await;
                crate::network::snat::endpoint::remove(network)?;
            }
            let waits = publisher.remaining_waits(network)?;
            publisher.release_assignment(network)?;
            Ok(waits)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = network;
            Ok(BTreeMap::new())
        }
    }

    /// Close losing histories under the realization lock. A publisher that has
    /// already withdrawn may still be waiting for confirmations from other owners.
    pub(super) async fn reconcile_snat_domain(&self, spec: &NetworkSpecValue) -> Result<bool> {
        self.reconcile_snat_domain_with_clock(spec, Instant::now)
            .await
    }

    /// Read the admission clock after withdrawal has saved the last outstanding reply wait.
    async fn reconcile_snat_domain_with_clock(
        &self,
        spec: &NetworkSpecValue,
        now: impl FnOnce() -> Instant,
    ) -> Result<bool> {
        if spec.driver != NetworkDriver::Vxlan || spec.snat_owners.is_empty() {
            return Ok(true);
        }

        let ownership = &self.inner.registry.snat;
        for previous in ownership.pending_withdrawals(spec).await? {
            let wait = if ownership.binding(spec.id)? == Some(previous) {
                self.stop_snat_publication(spec.id)
                    .await?
                    .into_values()
                    .max()
                    .unwrap_or(0)
            } else {
                0
            };
            ownership
                .confirm_withdrawal(spec.id, previous, wait)
                .await?;
        }

        // A deleted overlay may still owe its peers a withdrawal. After saving
        // it, keep the overlay deleted until a service or an operator recreates it.
        if spec.is_deleted() {
            return Ok(false);
        }

        match ownership.admit(spec, now).await? {
            Admission::Ready => Ok(true),
            Admission::AwaitingWithdrawal => {
                self.update_peer_state_error(
                    spec.id,
                    "waiting for NodePort publishers in the previous overlay to withdraw and drain"
                        .into(),
                )
                .await?;
                Ok(false)
            }
            Admission::UpdateOwners(owners) => {
                let mut selected = spec.clone();
                selected.snat_owners = owners;
                if self
                    .inner
                    .registry
                    .update_spec_if_current(spec, selected)
                    .await?
                    .is_some()
                {
                    self.schedule_spec_change(spec.id).await;
                }
                Ok(false)
            }
        }
    }

    /// Run one ownership check under the normal realization lock and report the bound domain.
    #[cfg(feature = "testkit")]
    pub async fn reconcile_snat_domain_at_for_test(
        &self,
        network: Uuid,
        now: Instant,
    ) -> Result<Option<Uuid>> {
        let lock = self.realization_lock(network).await;
        let _guard = lock.lock().await;
        let registry = &self.inner.registry;
        let spec = registry
            .get_spec(network)?
            .ok_or_else(|| anyhow::anyhow!("unknown overlay {network}"))?;

        self.reconcile_snat_domain_with_clock(&spec, || now).await?;
        registry.snat.binding(network)
    }

    /// Idle initial owners must also acknowledge a losing domain. An overlay
    /// with no local tasks has no ordinary realization work to trigger this check.
    pub(super) async fn reconcile_snat_conflicts(&self) -> Result<()> {
        for network in self.inner.registry.snat.conflicts().await? {
            let lock = self.realization_lock(network).await;
            let _guard = lock.lock().await;
            if let Some(spec) = self.inner.registry.get_spec(network)? {
                self.reconcile_snat_domain(&spec).await?;
            }
        }
        Ok(())
    }

    /// Return only ranges this member still owns. A peer can evict an unreachable
    /// member without receiving these transfers. Its ranges then stay reserved.
    pub(crate) async fn return_snat(&self, successor: Uuid, incarnation: u64) -> Result<Handoff> {
        let peers = &self.inner.cluster_registry;
        ensure!(
            successor != self.inner.node_id && peers.known_peers()?.contains(&successor),
            "a NodePort successor must be another member of this view"
        );
        if let Some(local) = peers.peer_value_unscoped(self.inner.node_id) {
            ensure!(
                incarnation >= local.membership.incarnation
                    && (!local.is_active() || incarnation > local.membership.incarnation),
                "the NodePort departure belongs to an earlier membership"
            );
        }

        let ownership = &self.inner.registry.snat;
        ownership.begin_departure(incarnation)?;
        let mut transfers = Handoff::default();
        let successor_incarnation = peers
            .peer_value_unscoped(successor)
            .ok_or_else(|| anyhow::anyhow!("unknown NodePort successor {successor}"))?
            .membership
            .incarnation;
        for spec in self.inner.registry.list_specs()? {
            if spec.snat_source_cidrs.is_empty() || spec.snat_owners.is_empty() {
                continue;
            }

            let lock = self.realization_lock(spec.id).await;
            let _guard = lock.lock().await;
            let waits = self.stop_snat_publication(spec.id).await?;
            transfers.extend(
                ownership
                    .handoff(&spec, successor, successor_incarnation, incarnation, &waits)
                    .await?,
            );
        }
        Ok(transfers)
    }
}
