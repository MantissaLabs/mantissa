//! Each overlay divides its reserved addresses once. Only the current owner can
//! transfer a range, and it records the transfer before anyone else can use it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use uuid::Uuid;

use super::SnatAssignment;
use crate::network::claims::NetworkAddressRecord;
use crate::network::types::NetworkSpecValue;
use crate::store::replicated::networks::NetworkAddressStore;
use shares::{Pool, Range, address_like, number};

mod departure;
pub(crate) use departure::Handoff;
mod domains;
pub(crate) use domains::Admission;
pub use domains::{Domain, Withdrawal};
mod peers;
mod shares;
mod waits;
mod wire;

/// A transfer names the exact addresses its issuer gave up. A receiver can use
/// them even when a different part of the issuer's history has not reached it yet.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct Grant {
    network: Uuid,
    domain: Uuid,
    issuer: Uuid,
    holder: Uuid,
    first: IpAddr,
    last: IpAddr,
    /// Every transfer advances the revision of the addresses it covers.
    revision: u64,
    /// A positive number identifies a request from this holder. Zero records a departure.
    ordinal: u64,
    published: bool,
    wait_ns: u64,
    /// Membership of the recipient when the issuer granted this range.
    incarnation: u64,
}

/// Distinguish two independent creations of the same named overlay. Recreating
/// a deleted overlay keeps its initial owners and the transfers they already made.
pub fn domain(spec: &NetworkSpecValue) -> Uuid {
    domain_id(spec.id, &spec.snat_owners)
}

/// Identify the initial owners independently of a later network specification update.
fn domain_id(network: Uuid, owners: &[Uuid]) -> Uuid {
    let mut hash = blake3::Hasher::new();
    hash.update(network.as_bytes());
    for id in owners {
        hash.update(id.as_bytes());
    }

    let mut bytes = [0; 16];
    bytes.copy_from_slice(&hash.finalize().as_bytes()[..16]);
    Uuid::from_bytes(bytes)
}

#[derive(Default)]
struct Index {
    clock: Option<u64>,
    grants: HashMap<Uuid, Vec<Grant>>,
    pools: HashMap<Uuid, Overlay>,
    domains: BTreeMap<Uuid, BTreeMap<Uuid, Vec<Uuid>>>,
    conflicts: BTreeSet<Uuid>,
    next_donor: HashMap<Uuid, usize>,
    withdrawals: BTreeMap<(Uuid, Uuid, Uuid), Withdrawal>,
    withdrawal_deadlines: BTreeMap<(Uuid, Uuid, Uuid, u64), std::time::Instant>,
}

struct Overlay {
    domain: Uuid,
    prefixes: Vec<String>,
    subnet: String,
    pool: Pool,
    requests: BTreeMap<(Uuid, Uuid, u64, u64), Grant>,
}

impl Overlay {
    /// Remember a donor's answer so a retry after a lost reply gets the same transfer.
    fn apply(&mut self, grant: &Grant, ownership: &Ownership) -> Result<()> {
        if self.domain != grant.domain {
            return Ok(());
        }

        self.pool.apply(grant);
        if grant.ordinal > 0 {
            self.requests.insert(
                (grant.issuer, grant.holder, grant.incarnation, grant.ordinal),
                grant.clone(),
            );
        }
        if grant.wait_ns > 0 {
            let record = NetworkAddressRecord::NodePort(grant.clone());
            self.pool
                .hold(grant, ownership.deadline(&record, grant.wait_ns)?);
        }
        Ok(())
    }
}

/// Serialize local decisions with receipt of transfers from other members.
#[derive(Clone)]
pub(crate) struct Ownership {
    store: NetworkAddressStore,
    database: Arc<mantissa_store::database::Database>,
    index: Arc<Mutex<Index>>,
}

impl Ownership {
    /// Rebuild the local view from the same durable store that feeds anti-entropy.
    pub(crate) fn new(
        store: NetworkAddressStore,
        database: Arc<mantissa_store::database::Database>,
    ) -> Self {
        Self {
            store,
            database,
            index: Arc::default(),
        }
    }

    /// Rebuild the index when anti-entropy installs a remote transfer or withdrawal.
    fn refresh(&self, index: &mut Index) -> Result<()> {
        let clock = self.store.change_clock();
        if index.clock == Some(clock) {
            return Ok(());
        }

        let (rows, _) = self.store.load_all()?;
        let mut fresh = Index {
            withdrawal_deadlines: std::mem::take(&mut index.withdrawal_deadlines),
            next_donor: std::mem::take(&mut index.next_donor),
            ..Default::default()
        };
        for (_, row) in rows {
            for record in row.as_slice() {
                match record {
                    NetworkAddressRecord::NodePort(grant) => {
                        fresh
                            .grants
                            .entry(grant.network)
                            .or_default()
                            .push(grant.clone());
                    }
                    NetworkAddressRecord::Domain(domain) => {
                        let histories = fresh.domains.entry(domain.network).or_default();
                        histories.insert(
                            domain_id(domain.network, &domain.owners),
                            domain.owners.clone(),
                        );
                        if histories.len() > 1 {
                            fresh.conflicts.insert(domain.network);
                        }
                    }
                    NetworkAddressRecord::Withdrawal(withdrawal) => {
                        let key = (withdrawal.network, withdrawal.domain, withdrawal.node);
                        if fresh
                            .withdrawals
                            .get(&key)
                            .is_some_and(|old| old.through >= withdrawal.through)
                        {
                            continue;
                        }
                        if withdrawal.wait_ns > 0
                            && let std::collections::btree_map::Entry::Vacant(entry) = fresh
                                .withdrawal_deadlines
                                .entry((key.0, key.1, key.2, withdrawal.through))
                        {
                            entry.insert(self.deadline(record, withdrawal.wait_ns)?);
                        }
                        fresh.withdrawals.insert(key, withdrawal.clone());
                    }
                    NetworkAddressRecord::Overlay(_) => {}
                }
            }
        }
        fresh.clock = Some(clock);
        *index = fresh;
        Ok(())
    }

    /// Build a range index only for overlays for which this node needs an ownership decision.
    fn overlay<'a>(
        &self,
        index: &'a mut Index,
        spec: &NetworkSpecValue,
    ) -> Result<&'a mut Overlay> {
        self.refresh(index)?;
        let domain = domain(spec);
        let changed = index.pools.get(&spec.id).is_none_or(|old| {
            old.domain != domain
                || old.prefixes != spec.snat_source_cidrs
                || old.subnet != spec.subnet_cidr
        });
        if changed {
            let mut overlay = Overlay {
                domain,
                prefixes: spec.snat_source_cidrs.clone(),
                subnet: spec.subnet_cidr.clone(),
                pool: Pool::new(spec)?,
                requests: BTreeMap::new(),
            };
            for grant in index.grants.get(&spec.id).into_iter().flatten() {
                overlay.apply(grant, self)?;
            }
            index.pools.insert(spec.id, overlay);
        }
        index
            .pools
            .get_mut(&spec.id)
            .context("missing NodePort address pool")
    }

    /// Commit before responding. An intervening remote write invalidates the cache.
    async fn save(&self, index: &mut Index, grant: &Grant) -> Result<()> {
        let record = NetworkAddressRecord::NodePort(grant.clone());
        let key = record.key()?;
        if self.store.exists(&key)? {
            return Ok(());
        }
        self.store.upsert(&key, record).await?;
        let clock = self.store.change_clock();
        if index.clock.and_then(|previous| previous.checked_add(1)) == Some(clock) {
            if let Some(overlay) = index.pools.get_mut(&grant.network) {
                overlay.apply(grant, self)?;
            }
            index
                .grants
                .entry(grant.network)
                .or_default()
                .push(grant.clone());
            index.clock = Some(clock);
        } else {
            index.clock = None;
        }
        Ok(())
    }

    /// List this publisher's concrete addresses after all observed transfers.
    pub(crate) async fn assignment(
        &self,
        holder: Uuid,
        spec: &NetworkSpecValue,
    ) -> Result<Option<SnatAssignment>> {
        if spec.snat_owners.is_empty() || spec.snat_source_cidrs.is_empty() {
            return Ok(None);
        }
        let mut index = self.index.lock().await;
        self.refresh(&mut index)?;
        let requested = domain(spec);
        if index.winner(spec.id) != Some(requested)
            || index.permanently_closed(spec.id, requested, holder)
        {
            return Ok(None);
        }
        let cutoff = index
            .withdrawals
            .get(&(spec.id, requested, holder))
            .map(|row| row.through);
        let overlay = self.overlay(&mut index, spec)?;
        let cidrs: Vec<_> = overlay
            .pool
            .owned(holder)
            .filter(|range| {
                range.published && cutoff.is_none_or(|closed| range.incarnation > closed)
            })
            .map(|range| {
                format!(
                    "{}/{}",
                    range.first,
                    if range.first.is_ipv4() { 32 } else { 128 }
                )
            })
            .collect();
        Ok((!cidrs.is_empty()).then_some(SnatAssignment {
            network_id: spec.id,
            node_id: holder,
            revision: cidrs.len() as u64,
            cidrs,
        }))
    }

    /// Reserve one local source, or transfer half a free range to a remote requester.
    /// The requester can then grow from that range while the donor is offline.
    pub(crate) async fn issue(
        &self,
        spec: &NetworkSpecValue,
        holder: Uuid,
        ordinal: u64,
        incarnation: u64,
    ) -> Result<Option<Grant>> {
        ensure!(ordinal > 0, "NodePort address requests start at one");
        let issuer = *self.store.local_actor();
        let mut index = self.index.lock().await;
        self.register_domain(&mut index, spec).await?;
        let requested = domain(spec);
        if index.winner(spec.id) != Some(requested)
            || index.permanently_closed(spec.id, requested, issuer)
            || !self.bind_if_new(spec.id, requested)?
        {
            return Ok(None);
        }
        if index
            .withdrawals
            .get(&(spec.id, requested, holder))
            .is_some_and(|row| incarnation <= row.through)
        {
            return Ok(None);
        }
        let cutoff = index
            .withdrawals
            .get(&(spec.id, requested, issuer))
            .map(|withdrawal| withdrawal.through);
        let overlay = self.overlay(&mut index, spec)?;
        if let Some(grant) = overlay
            .requests
            .get(&(issuer, holder, incarnation, ordinal))
        {
            return Ok(Some(grant.clone()));
        }
        let Some(range) = overlay
            .pool
            .owned(issuer)
            .filter(|range| {
                range.available() && cutoff.is_none_or(|closed| range.incarnation > closed)
            })
            .max_by_key(|range| number(range.last) - number(range.first))
        else {
            return Ok(None);
        };

        let published = issuer == holder;
        let last = if published {
            range.first
        } else {
            address_like(
                range.first,
                number(range.first) + (number(range.last) - number(range.first)) / 2,
            )
        };
        let mut grant = Grant::transfer(spec, range, holder, last, ordinal, published)?;
        grant.incarnation = incarnation;
        self.save(&mut index, &grant).await?;
        Ok(Some(grant))
    }
}

impl Grant {
    /// Increase the revision only for the part of the range the issuer is transferring.
    fn transfer(
        spec: &NetworkSpecValue,
        range: Range,
        holder: Uuid,
        last: IpAddr,
        ordinal: u64,
        published: bool,
    ) -> Result<Self> {
        Ok(Self {
            network: spec.id,
            domain: domain(spec),
            issuer: range.owner,
            holder,
            first: range.first,
            last,
            revision: range
                .revision
                .checked_add(1)
                .context("NodePort address transfer revision exhausted")?,
            ordinal,
            published,
            wait_ns: 0,
            incarnation: 0,
        })
    }

    /// Check the same invariants for a direct reply and a record received through anti-entropy.
    pub(crate) fn validate(&self) -> Result<()> {
        ensure!(
            self.first.is_ipv4() == self.last.is_ipv4() && self.first <= self.last,
            "invalid NodePort address range"
        );
        ensure!(self.revision > 0, "invalid NodePort transfer revision");
        ensure!(
            self.wait_ns == 0 || (self.first == self.last && self.ordinal == 0),
            "a drain wait must belong to a returned source address"
        );
        if self.published {
            ensure!(
                self.first == self.last && self.issuer == self.holder && self.ordinal > 0,
                "only the owner can publish a single NodePort address"
            );
        } else {
            ensure!(
                self.issuer != self.holder,
                "a NodePort transfer needs a new owner"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
