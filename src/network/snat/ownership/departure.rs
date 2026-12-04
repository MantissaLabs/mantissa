//! A departure can return only the ranges still held on the departing node's disk.

use super::{Grant, Ownership, Withdrawal};
use crate::network::claims::NetworkAddressRecord;
use crate::network::types::NetworkSpecValue;
use anyhow::{Context, Result, ensure};
use redb::ReadableTable;
use std::collections::BTreeMap;
use std::net::IpAddr;
use uuid::Uuid;

const DEPARTURES: redb::TableDefinition<&[u8; 16], u64> =
    redb::TableDefinition::new("local-nodeport-departure");

/// A successor saves these records before acknowledging a cooperative departure.
#[derive(Clone, Default)]
pub(crate) struct Handoff {
    pub(super) grants: Vec<Grant>,
    pub(super) withdrawals: Vec<Withdrawal>,
}

impl Handoff {
    /// Combine the transfers for all overlays in one membership operation.
    pub(crate) fn extend(&mut self, other: Self) {
        self.grants.extend(other.grants);
        self.withdrawals.extend(other.withdrawals);
    }
}

impl Ownership {
    /// Stop this membership incarnation from opening another endpoint while
    /// its existing addresses are being handed to a survivor.
    pub(crate) fn begin_departure(&self, incarnation: u64) -> Result<()> {
        let node = self.store.local_actor().as_bytes();
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(DEPARTURES)?;
            let previous = table.get(node)?.map(|value| value.value());
            if previous.is_none_or(|old| old < incarnation) {
                table.insert(node, incarnation)?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// A later, explicit rejoin can acquire new rights under its new incarnation.
    pub(crate) fn departing(&self, peers: &crate::registry::Registry) -> Result<bool> {
        let local = *self.store.local_actor();
        let read = self.database.begin_read()?;
        let table = match read.open_table(DEPARTURES) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let Some(row) = table.get(local.as_bytes())? else {
            return Ok(false);
        };
        let cutoff = row.value();
        Ok(peers
            .peer_value_unscoped(local)
            .is_none_or(|peer| !peer.is_active() || peer.membership.incarnation <= cutoff))
    }

    /// Return the exact ranges still on disk. A successor can retrieve the same
    /// transfers if the acknowledgement was lost after the donor committed them.
    pub(crate) async fn handoff(
        &self,
        spec: &NetworkSpecValue,
        successor: Uuid,
        successor_incarnation: u64,
        through: u64,
        waits: &BTreeMap<IpAddr, u64>,
    ) -> Result<Handoff> {
        let local = *self.store.local_actor();
        ensure!(
            local != successor,
            "a departing node needs a different successor"
        );
        let mut index = self.index.lock().await;
        self.register_domain(&mut index, spec).await?;

        // Preserve earlier transfers even if this successor has missed the donor's
        // reply to a third member and the donor never comes back online.
        let mut handoff = Handoff {
            grants: index
                .grants
                .get(&spec.id)
                .into_iter()
                .flatten()
                .filter(|grant| grant.issuer == local && grant.holder != local)
                .cloned()
                .collect(),
            withdrawals: Vec::new(),
        };
        let wait_ns = waits.values().copied().max().unwrap_or_default();
        let histories = &index.domains[&spec.id];
        let (&domain, owners) = histories
            .first_key_value()
            .context("missing initial NodePort address owners")?;
        let retired: Vec<_> = histories
            .iter()
            .skip(1)
            .filter(|(id, owners)| {
                owners.contains(&local)
                    || index
                        .grants
                        .get(&spec.id)
                        .into_iter()
                        .flatten()
                        .any(|grant| grant.domain == **id && grant.holder == local)
            })
            .map(|(&id, _)| id)
            .collect();
        let mut selected = spec.clone();
        selected.snat_owners.clone_from(owners);
        let spec = &selected;

        // A departure can race a merge. Send the successor a confirmation for
        // each older history while the publisher is still reachable.
        for old in retired {
            let proof = self
                .record_withdrawal(&index, spec.id, old, local, through, wait_ns)
                .await?;
            handoff.withdrawals.push(proof);
        }
        let previous = index
            .withdrawals
            .get(&(spec.id, domain, local))
            .map(|row| row.through);
        let overlay = self.overlay(&mut index, spec)?;
        let ranges: Vec<_> = overlay
            .pool
            .owned(local)
            .filter(|range| previous.is_none_or(|closed| range.incarnation > closed))
            .collect();
        let grants = index
            .grants
            .get(&spec.id)
            .into_iter()
            .flatten()
            .filter(|grant| grant.domain == domain);
        if ranges.is_empty()
            && !spec.snat_owners.contains(&local)
            && !grants.clone().any(|grant| grant.holder == local)
        {
            return Ok(handoff);
        }
        let mut returned = Vec::new();
        for range in ranges {
            let mut grant = Grant::transfer(spec, range, successor, range.last, 0, false)?;
            grant.incarnation = successor_incarnation;
            grant.wait_ns = waits
                .get(&range.first)
                .copied()
                .unwrap_or_default()
                .max(range.remaining_ns());
            returned.push(NetworkAddressRecord::NodePort(grant.clone()));
            handoff.grants.push(grant);
        }

        self.save_handoff_records(returned).await?;
        self.refresh(&mut index)?;
        let withdrawal = self
            .record_withdrawal(&index, spec.id, domain, local, through, wait_ns)
            .await?;
        handoff.withdrawals.push(withdrawal);
        Ok(handoff)
    }

    /// Store the missing records in one transaction. Replaying a successful
    /// handoff leaves the existing rows and their MST root unchanged.
    async fn save_handoff_records(
        &self,
        records: impl IntoIterator<Item = NetworkAddressRecord>,
    ) -> Result<()> {
        let mut missing = Vec::new();
        for record in records {
            let key = record.key()?;
            if !self.store.exists(&key)? {
                missing.push((key, record));
            }
        }
        self.store.upsert_many(missing).await?;
        Ok(())
    }

    /// Save the issuer's outgoing transfers alongside its departure. The successor
    /// may be the only remaining peer that can deliver a third member's grant.
    pub(crate) async fn accept_returns(&self, handoff: Handoff) -> Result<()> {
        let Some(first) = handoff.withdrawals.first() else {
            ensure!(
                handoff.grants.is_empty(),
                "NodePort departure transfers have no issuer confirmation"
            );
            return Ok(());
        };
        let issuer = first.node;
        ensure!(
            issuer != *self.store.local_actor(),
            "a NodePort successor cannot confirm its own departure"
        );
        let mut records = Vec::new();
        for withdrawal in handoff.withdrawals {
            ensure!(
                withdrawal.node == issuer,
                "conflicting NodePort departure issuers"
            );
            records.push(NetworkAddressRecord::Withdrawal(withdrawal));
        }
        for grant in handoff.grants {
            ensure!(
                grant.issuer == issuer && grant.holder != issuer && !grant.published,
                "unexpected NodePort departure transfer"
            );
            records.push(NetworkAddressRecord::NodePort(grant));
        }

        let _guard = self.index.lock().await;
        self.save_handoff_records(records).await
    }
}
