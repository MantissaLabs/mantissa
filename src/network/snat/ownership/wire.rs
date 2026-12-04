//! Encode the same transfer for a direct reply and for the recipient's durable ledger.

use super::{Grant, Handoff, Withdrawal};
use anyhow::Result;
use mantissa_protocol::network::{snat_grant, snat_handoff};
use uuid::Uuid;

impl Grant {
    /// Send the complete transfer so delivery need not wait for the next anti-entropy round.
    pub(crate) fn write(&self, mut out: snat_grant::Builder<'_>) {
        out.set_network(self.network.as_bytes());
        out.set_domain(self.domain.as_bytes());
        out.set_issuer(self.issuer.as_bytes());
        out.set_holder(self.holder.as_bytes());
        out.set_first(self.first.to_string());
        out.set_last(self.last.to_string());
        out.set_revision(self.revision);
        out.set_ordinal(self.ordinal);
        out.set_published(self.published);
        out.set_wait_ns(self.wait_ns);
        out.set_incarnation(self.incarnation);
    }

    /// Check the address family and range before accepting a transfer from a peer.
    pub(crate) fn read(input: snat_grant::Reader<'_>) -> Result<Self> {
        let grant = Self {
            network: Uuid::from_slice(input.get_network()?)?,
            domain: Uuid::from_slice(input.get_domain()?)?,
            issuer: Uuid::from_slice(input.get_issuer()?)?,
            holder: Uuid::from_slice(input.get_holder()?)?,
            first: input.get_first()?.to_str()?.parse()?,
            last: input.get_last()?.to_str()?.parse()?,
            revision: input.get_revision(),
            ordinal: input.get_ordinal(),
            published: input.get_published(),
            wait_ns: input.get_wait_ns(),
            incarnation: input.get_incarnation(),
        };
        grant.validate()?;
        Ok(grant)
    }
}

impl Handoff {
    /// Deliver the ranges and the issuer's last outgoing transfers together.
    pub(crate) fn write(&self, mut out: snat_handoff::Builder<'_>) {
        let mut grants = out.reborrow().init_grants(self.grants.len() as u32);
        for (i, grant) in self.grants.iter().enumerate() {
            grant.write(grants.reborrow().get(i as u32));
        }

        let mut withdrawals = out.init_withdrawals(self.withdrawals.len() as u32);
        for (i, withdrawal) in self.withdrawals.iter().enumerate() {
            let mut row = withdrawals.reborrow().get(i as u32);
            row.set_network(withdrawal.network.as_bytes());
            row.set_domain(withdrawal.domain.as_bytes());
            row.set_node(withdrawal.node.as_bytes());
            row.set_through(withdrawal.through);
            row.set_wait_ns(withdrawal.wait_ns);
            let mut recipients = row.init_recipients(withdrawal.recipients.len() as u32);
            for (j, (node, incarnation)) in withdrawal.recipients.iter().enumerate() {
                let mut peer = recipients.reborrow().get(j as u32);
                peer.set_node(node.as_bytes());
                peer.set_incarnation(*incarnation);
            }
        }
    }

    /// Decode both halves of a departure before applying any of its transfers.
    pub(crate) fn read(input: snat_handoff::Reader<'_>) -> Result<Self> {
        let grants = input
            .get_grants()?
            .iter()
            .map(Grant::read)
            .collect::<Result<_>>()?;
        let mut withdrawals = Vec::new();
        for row in input.get_withdrawals()? {
            let mut recipients = std::collections::BTreeMap::new();
            for peer in row.get_recipients()? {
                recipients.insert(Uuid::from_slice(peer.get_node()?)?, peer.get_incarnation());
            }
            withdrawals.push(Withdrawal {
                network: Uuid::from_slice(row.get_network()?)?,
                domain: Uuid::from_slice(row.get_domain()?)?,
                node: Uuid::from_slice(row.get_node()?)?,
                through: row.get_through(),
                recipients,
                wait_ns: row.get_wait_ns(),
            });
        }
        Ok(Self {
            grants,
            withdrawals,
        })
    }
}
