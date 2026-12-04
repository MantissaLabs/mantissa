//! Keep different allocation histories apart until the old publishers confirm withdrawal.

use super::{Index, Ownership, domain};
use crate::network::claims::NetworkAddressRecord;
use crate::network::types::NetworkSpecValue;
use anyhow::{Context, Result, ensure};
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use uuid::Uuid;

const BINDINGS: TableDefinition<(&[u8; 16], &[u8; 16]), &[u8; 16]> =
    TableDefinition::new("local-nodeport-overlay-domains");

/// Immutable evidence of the original issuers, including owners that have gone offline.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, Hash)]
pub struct Domain {
    pub(super) network: Uuid,
    pub(super) owners: Vec<Uuid>,
}

/// A holder saves this record after stopping publication. Its list of recipients
/// lets a peer discover a transfer that has not yet reached it through anti-entropy.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, Hash)]
pub struct Withdrawal {
    pub(super) network: Uuid,
    pub(super) domain: Uuid,
    pub(super) node: Uuid,
    /// A leave closes membership through this incarnation. A losing overlay closes all incarnations.
    pub(super) through: u64,
    pub(super) recipients: BTreeMap<Uuid, u64>,
    pub(super) wait_ns: u64,
}

/// The controller publishes only after this node has joined the selected history.
pub(crate) enum Admission {
    Ready,
    AwaitingWithdrawal,
    UpdateOwners(Vec<Uuid>),
}

impl Index {
    /// Every peer chooses the same history once the immutable records converge.
    pub(super) fn winner(&self, network: Uuid) -> Option<Uuid> {
        self.domains
            .get(&network)?
            .first_key_value()
            .map(|(&id, _)| id)
    }

    /// A member can acquire fresh grants after a leave. Closing a losing domain
    /// covers every incarnation because this overlay will never use that domain again.
    pub(super) fn permanently_closed(&self, network: Uuid, domain: Uuid, node: Uuid) -> bool {
        self.withdrawals
            .get(&(network, domain, node))
            .is_some_and(|w| w.through == u64::MAX)
    }

    /// Identify every losing history in which this node could still publish or lend.
    fn open_histories(&self, network: Uuid, local: Uuid, bound: Option<Uuid>) -> Vec<Uuid> {
        self.domains
            .get(&network)
            .into_iter()
            .flat_map(|histories| histories.iter().skip(1))
            .filter(|(domain, owners)| {
                !self.permanently_closed(network, **domain, local)
                    && (bound == Some(**domain)
                        || owners.contains(&local)
                        || self
                            .grants
                            .get(&network)
                            .into_iter()
                            .flatten()
                            .any(|grant| grant.domain == **domain && grant.holder == local))
            })
            .map(|(&domain, _)| domain)
            .collect()
    }

    /// Follow outgoing transfers from the original owners. Unknown recipients,
    /// missing confirmations and outstanding reply waits all keep the histories apart.
    fn drained(&self, network: Uuid, domain: Uuid, now: Instant) -> bool {
        let Some(initial) = self
            .domains
            .get(&network)
            .and_then(|domains| domains.get(&domain))
        else {
            return false;
        };
        let mut pending: Vec<_> = initial.iter().map(|&node| (node, 0)).collect();
        let mut visited = BTreeSet::new();
        while let Some((node, incarnation)) = pending.pop() {
            if !visited.insert((node, incarnation)) {
                continue;
            }
            let key = (network, domain, node);
            let Some(withdrawal) = self.withdrawals.get(&key) else {
                return false;
            };
            if withdrawal.through < incarnation {
                return false;
            }
            let deadline =
                self.withdrawal_deadlines
                    .get(&(network, domain, node, withdrawal.through));
            if deadline.is_some_and(|deadline| now < *deadline) {
                return false;
            }
            pending.extend(withdrawal.recipients.iter().map(|(&id, &era)| (id, era)));
        }
        true
    }
}

impl Ownership {
    /// Save a domain before issuing addresses or allowing forwarding on its overlay.
    pub(super) async fn register_domain(
        &self,
        index: &mut Index,
        spec: &NetworkSpecValue,
    ) -> Result<()> {
        self.refresh(index)?;
        let id = domain(spec);
        if index
            .domains
            .get(&spec.id)
            .is_some_and(|domains| domains.contains_key(&id))
        {
            return Ok(());
        }
        ensure!(
            !spec.snat_owners.is_empty(),
            "overlay {} has no initial address owners",
            spec.id
        );
        let record = NetworkAddressRecord::Domain(Domain {
            network: spec.id,
            owners: spec.snat_owners.clone(),
        });
        self.store.upsert(&record.key()?, record).await?;
        self.refresh(index)
    }

    /// Read the domain last admitted to the local dataplane, including after a reboot.
    pub(crate) fn binding(&self, network: Uuid) -> Result<Option<Uuid>> {
        let read = self.database.begin_read()?;
        let table = match read.open_table(BINDINGS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        let key = (self.store.local_actor().as_bytes(), network.as_bytes());
        Ok(table.get(key)?.map(|row| Uuid::from_bytes(*row.value())))
    }

    /// Save admission before exposing the first socket or remote forwarding entry.
    fn bind(&self, network: Uuid, domain: Uuid) -> Result<()> {
        let write = self.database.begin_write()?;
        write.open_table(BINDINGS)?.insert(
            (self.store.local_actor().as_bytes(), network.as_bytes()),
            domain.as_bytes(),
        )?;
        write.commit()?;
        Ok(())
    }

    /// A donor can bind on first use. Moving a bound node requires the controller to withdraw it.
    pub(super) fn bind_if_new(&self, network: Uuid, domain: Uuid) -> Result<bool> {
        if let Some(current) = self.binding(network)? {
            return Ok(current == domain);
        }
        self.bind(network, domain)?;
        Ok(true)
    }

    /// Return the losing domains that might require a withdrawal from this node.
    pub(crate) async fn pending_withdrawals(&self, spec: &NetworkSpecValue) -> Result<Vec<Uuid>> {
        let mut index = self.index.lock().await;
        self.register_domain(&mut index, spec).await?;
        if !index.conflicts.contains(&spec.id) {
            return Ok(Vec::new());
        }
        let local = *self.store.local_actor();
        Ok(index.open_histories(spec.id, local, self.binding(spec.id)?))
    }

    /// Freeze the issuer's transfer history. Any request that raced the withdrawal
    /// either appears among these recipients or will observe the closed domain.
    pub(crate) async fn confirm_withdrawal(
        &self,
        network: Uuid,
        domain: Uuid,
        wait_ns: u64,
    ) -> Result<()> {
        let local = *self.store.local_actor();
        let mut index = self.index.lock().await;
        self.refresh(&mut index)?;
        ensure!(
            index.winner(network).is_some_and(|winner| winner < domain),
            "cannot retire the selected NodePort address domain"
        );
        self.record_withdrawal(&index, network, domain, local, u64::MAX, wait_ns)
            .await?;
        Ok(())
    }

    /// Attest to the issuer's last outgoing transfers for the membership being closed.
    /// A later rejoin needs a fresh grant from a member whose own history remains open.
    pub(super) async fn record_withdrawal(
        &self,
        index: &Index,
        network: Uuid,
        domain: Uuid,
        local: Uuid,
        through: u64,
        mut wait_ns: u64,
    ) -> Result<Withdrawal> {
        if let Some(previous) = index.withdrawals.get(&(network, domain, local)) {
            if previous.through >= through {
                return Ok(previous.clone());
            }
            if let Some(deadline) =
                index
                    .withdrawal_deadlines
                    .get(&(network, domain, local, previous.through))
            {
                wait_ns = wait_ns.max(
                    deadline
                        .saturating_duration_since(Instant::now())
                        .as_nanos() as u64,
                );
            }
        }

        let mut recipients = BTreeMap::<Uuid, u64>::new();
        for grant in index
            .grants
            .get(&network)
            .into_iter()
            .flatten()
            .filter(|g| g.domain == domain)
        {
            if grant.issuer == local && grant.holder != local {
                let latest = recipients.entry(grant.holder).or_default();
                *latest = (*latest).max(grant.incarnation);
            }
            if grant.holder == local && grant.wait_ns > 0 {
                let record = NetworkAddressRecord::NodePort(grant.clone());
                let remaining = self.remaining_wait(&record, grant.wait_ns)?;
                wait_ns = wait_ns.max(remaining.as_nanos() as u64);
            }
        }
        let withdrawal = Withdrawal {
            network,
            domain,
            node: local,
            through,
            recipients,
            wait_ns,
        };
        let record = NetworkAddressRecord::Withdrawal(withdrawal.clone());
        self.store.upsert(&record.key()?, record).await?;
        Ok(withdrawal)
    }

    /// Move to the selected history only after all holders of the previous history
    /// stopped and their last replies drained. Peers already in the selected history can continue.
    pub(crate) async fn admit(
        &self,
        spec: &NetworkSpecValue,
        now: impl FnOnce() -> Instant,
    ) -> Result<Admission> {
        let mut index = self.index.lock().await;
        self.register_domain(&mut index, spec).await?;
        let winner = index
            .winner(spec.id)
            .context("missing NodePort address domain")?;
        let bound = self.binding(spec.id)?;
        if let Some(previous) = bound
            && previous != winner
            && !index.drained(spec.id, previous, now())
        {
            return Ok(Admission::AwaitingWithdrawal);
        }
        if bound != Some(winner) {
            self.bind(spec.id, winner)?;
        }
        let owners = &index.domains[&spec.id][&winner];
        if &spec.snat_owners != owners {
            return Ok(Admission::UpdateOwners(owners.clone()));
        }
        if index.conflicts.contains(&spec.id)
            && index
                .open_histories(spec.id, *self.store.local_actor(), Some(winner))
                .is_empty()
        {
            index.conflicts.remove(&spec.id);
        }
        Ok(Admission::Ready)
    }

    /// Limit background withdrawal checks to overlays with confirmed competing histories.
    pub(crate) async fn conflicts(&self) -> Result<Vec<Uuid>> {
        let mut index = self.index.lock().await;
        self.refresh(&mut index)?;
        Ok(index.conflicts.iter().copied().collect())
    }
}

#[cfg(feature = "testkit")]
impl crate::network::registry::NetworkRegistry {
    /// Read the deadline recorded when this publisher withdrew from its old overlay.
    pub async fn local_snat_withdrawal_deadline_for_test(
        &self,
        network: Uuid,
        domain: Uuid,
    ) -> Result<Option<Instant>> {
        let mut index = self.snat.index.lock().await;
        self.snat.refresh(&mut index)?;
        let local = *self.snat.store.local_actor();
        Ok(index
            .withdrawal_deadlines
            .get(&(network, domain, local, u64::MAX))
            .copied())
    }
}
