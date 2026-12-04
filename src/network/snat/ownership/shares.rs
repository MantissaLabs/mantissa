//! Reconstruct one overlay's address ranges from its initial owners and later transfers.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use anyhow::{Result, ensure};
use uuid::Uuid;

use super::Grant;
use crate::network::defaults::CidrBlock;
use crate::network::snat::usable_address_bounds;
use crate::network::types::NetworkSpecValue;

/// A revision applies only to the addresses in this range. Transferring part of
/// a range leaves its neighbors at their previous revision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Range {
    pub first: IpAddr,
    pub last: IpAddr,
    pub owner: Uuid,
    pub revision: u64,
    pub incarnation: u64,
    pub published: bool,
    wait: Option<std::time::Instant>,
}

impl Range {
    /// A returned source stays unavailable until its former publisher's replies have drained.
    pub fn available(self) -> bool {
        !self.published
            && self
                .wait
                .is_none_or(|deadline| std::time::Instant::now() >= deadline)
    }

    /// Preserve any outstanding wait when the recipient also leaves.
    pub fn remaining_ns(self) -> u64 {
        self.wait.map_or(0, |deadline| {
            deadline
                .saturating_duration_since(std::time::Instant::now())
                .as_nanos() as u64
        })
    }
}

/// Store contiguous ranges so transferring half an IPv6 prefix costs one record.
#[derive(Default)]
pub(super) struct Pool {
    ranges: BTreeMap<IpAddr, Range>,
    by_owner: BTreeMap<Uuid, BTreeSet<IpAddr>>,
}

impl Pool {
    /// Divide each prefix among its original owners. Adding a separate prefix
    /// leaves the ownership of every existing address unchanged.
    pub fn new(spec: &NetworkSpecValue) -> Result<Self> {
        let overlay = CidrBlock::parse(&spec.subnet_cidr).map_err(anyhow::Error::msg)?;
        let count = spec.snat_owners.len() as u128;
        ensure!(
            count > 0,
            "network {} has no initial address owners",
            spec.id
        );
        let mut pool = Self::default();
        for cidr in &spec.snat_source_cidrs {
            let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
            let Some((mut first, last)) = usable_address_bounds(overlay, block) else {
                continue;
            };

            let size = last - first + 1;
            for (index, &owner) in spec.snat_owners.iter().enumerate() {
                let length = size / count + u128::from((index as u128) < size % count);
                if length == 0 {
                    break;
                }
                let end = first + (length - 1);
                pool.insert(Range {
                    first: block.address_at(first),
                    last: block.address_at(end),
                    owner,
                    revision: 0,
                    incarnation: 0,
                    published: false,
                    wait: None,
                });
                if end == last {
                    break;
                }
                first = end + 1;
            }
        }
        Ok(pool)
    }

    /// Keep the start address as the search key when splitting or restoring a range.
    fn insert(&mut self, range: Range) {
        self.by_owner
            .entry(range.owner)
            .or_default()
            .insert(range.first);
        self.ranges.insert(range.first, range);
    }

    /// Apply only the parts that have an older revision. Anti-entropy can deliver
    /// a child's transfer before its parent's, or replay a transfer after its return.
    pub fn apply(&mut self, grant: &Grant) {
        let start = self
            .ranges
            .range(..=grant.first)
            .next_back()
            .map_or(grant.first, |(&first, _)| first);
        let previous: Vec<_> = self
            .ranges
            .range(start..=grant.last)
            .map(|(_, range)| *range)
            .filter(|range| range.last >= grant.first && range.revision < grant.revision)
            .collect();

        for old in previous {
            self.ranges.remove(&old.first);
            if let Some(keys) = self.by_owner.get_mut(&old.owner) {
                keys.remove(&old.first);
            }
            if old.first < grant.first {
                self.insert(Range {
                    last: address_like(grant.first, number(grant.first) - 1),
                    ..old
                });
            }
            if grant.last < old.last {
                self.insert(Range {
                    first: address_like(grant.last, number(grant.last) + 1),
                    ..old
                });
            }

            self.insert(Range {
                first: old.first.max(grant.first),
                last: old.last.min(grant.last),
                revision: grant.revision,
                incarnation: grant.incarnation,
                owner: grant.holder,
                published: grant.published,
                wait: None,
            });
        }
    }

    /// An older return may arrive after the next transfer of this address.
    /// Apply its delay only while that return is the current revision.
    pub fn hold(&mut self, grant: &Grant, deadline: std::time::Instant) {
        if let Some(range) = self.ranges.get_mut(&grant.first)
            && range.revision == grant.revision
        {
            range.wait = Some(deadline);
        }
    }

    /// Inspect only ranges the holder can still use or hand to a departing peer's successor.
    pub fn owned(&self, owner: Uuid) -> impl Iterator<Item = Range> + '_ {
        self.by_owner
            .get(&owner)
            .into_iter()
            .flatten()
            .map(|ip| self.ranges[ip])
    }
}

/// Convert either family to an integer for inclusive range arithmetic.
pub(super) fn number(address: IpAddr) -> u128 {
    match address {
        IpAddr::V4(address) => u32::from(address).into(),
        IpAddr::V6(address) => address.into(),
    }
}

/// Restore the address family after an operation within one range.
pub(super) fn address_like(example: IpAddr, value: u128) -> IpAddr {
    match example {
        IpAddr::V4(_) => IpAddr::V4((value as u32).into()),
        IpAddr::V6(_) => IpAddr::V6(value.into()),
    }
}
