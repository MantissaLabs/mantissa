//! Keep local source address history beside the node identity that owns the assignment.

use anyhow::{Context, Result, ensure};
use mantissa_store::database::Database;
use once_cell::sync::OnceCell;
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use uuid::Uuid;

use super::{SnatAssignment, usable_address_bounds, validate_assignment_reload};
use crate::network::defaults::CidrBlock;
use crate::network::nodeport::recovery::{
    FlowDeadlines, RecoveryClock, maximum_drain_ns, pin_path,
};

const HISTORIES: TableDefinition<(&[u8], &[u8]), &str> =
    TableDefinition::new("local-nodeport-addresses");

const ACCEPTED_ASSIGNMENTS: TableDefinition<(&[u8], &[u8]), &str> =
    TableDefinition::new("accepted-snat-assignments");
const OWNERSHIP_MAPS: TableDefinition<&[u8], &[u8; 16]> =
    TableDefinition::new("local-nodeport-ownership-map");

#[derive(Default, Serialize, Deserialize)]
struct AddressHistory {
    published: BTreeMap<IpAddr, u32>,
    held: BTreeMap<IpAddr, AddressHold>,
}

/// Keep the last confirmed wait as well as its deadline. A new boot has its own clock.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct AddressHold {
    boot: Uuid,
    deadline_ns: u64,
    remaining_ns: u64,
}

/// Share one recovery pass across all overlays managed by this publisher.
pub(crate) struct PublisherAddresses {
    database: Arc<Database>,
    node: Uuid,
    recovered: OnceCell<()>,
}

impl PublisherAddresses {
    /// Use the same database as the durable node UUID. Losing a separate file must never
    /// turn an address that served traffic into a new assignment.
    pub(crate) fn new(database: Arc<Database>, node: Uuid) -> Self {
        Self {
            database,
            node,
            recovered: OnceCell::new(),
        }
    }

    /// Finish the previous publication before selecting an address on any overlay.
    /// A large flow map can take time to read, so keep the network event loop available.
    pub(crate) async fn recover(self: &Arc<Self>) -> Result<()> {
        if self.recovered.get().is_some() {
            return Ok(());
        }
        let publisher = Arc::clone(self);
        tokio::task::spawn_blocking(move || {
            publisher
                .recovered
                .get_or_try_init(|| publisher.finish_publications())
                .copied()
        })
        .await?
    }

    /// Save remaining waits after orderly socket withdrawal. If startup was interrupted,
    /// join its recovery before the replacement publisher can open the same history.
    pub(crate) async fn shutdown(self: &Arc<Self>) -> Result<()> {
        if self.recovered.get().is_none() {
            return self.recover().await;
        }

        let publisher = Arc::clone(self);
        tokio::task::spawn_blocking(move || publisher.finish_publications()).await?
    }

    /// Take one snapshot for the whole publisher before discarding its old flow maps.
    /// Keep the node database available to other writers during the kernel map walk.
    fn finish_publications(&self) -> Result<()> {
        let Some(map) = self.ownership_map()? else {
            return Ok(());
        };

        self.finish_ownership_map(&pin_path(map))?;
        let write = self.database.begin_write()?;
        write
            .open_table(OWNERSHIP_MAPS)?
            .remove(self.node.as_bytes().as_slice())?;
        write.commit()?;
        Ok(())
    }

    /// Read the map identifier recorded before the publisher exposed any source addresses.
    fn ownership_map(&self) -> Result<Option<Uuid>> {
        let read = self.database.begin_read()?;
        let owners = match read.open_table(OWNERSHIP_MAPS) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(None),
            Err(error) => return Err(error.into()),
        };
        Ok(owners
            .get(self.node.as_bytes().as_slice())?
            .map(|value| Uuid::from_bytes(*value.value())))
    }

    /// Keep the pin until every address deadline is durable. A crash before unlinking it
    /// leaves the next publisher enough information to finish cleanup.
    fn finish_ownership_map(&self, pin: &std::path::Path) -> Result<()> {
        let deadlines = FlowDeadlines::read(pin, |_| true);
        self.save_remaining_waits(deadlines.as_ref(), RecoveryClock::now()?)?;

        FlowDeadlines::remove_pin(pin)
    }

    /// Commit the remaining waits for every overlay together. The old map can then
    /// be released without losing the deadlines it supplied.
    fn save_remaining_waits(
        &self,
        deadlines: Option<&FlowDeadlines>,
        clock: RecoveryClock,
    ) -> Result<()> {
        let node = self.node.as_bytes().as_slice();
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(HISTORIES)?;
            let first = Uuid::nil();
            let last = Uuid::max();
            let mut updates = Vec::new();
            for entry in table
                .range((node, first.as_bytes().as_slice())..=(node, last.as_bytes().as_slice()))?
            {
                let (key, value) = entry?;
                let mut history: AddressHistory = ron::from_str(value.value())?;
                if history.published.is_empty() && history.held.is_empty() {
                    continue;
                }

                history.expire_holds(clock);
                history.finish(deadlines, clock);
                updates.push((Uuid::from_slice(key.value().1)?, ron::to_string(&history)?));
            }

            for (network, value) in updates {
                table.insert((node, network.as_bytes().as_slice()), value.as_str())?;
            }
        }
        write.commit()?;

        Ok(())
    }

    /// Remember the assignment before preparing its endpoint. A previously accepted
    /// assignment must still have its address history when the publisher reopens it.
    pub(crate) fn accept(&self, assignment: &SnatAssignment) -> Result<()> {
        let key = (
            self.node.as_bytes().as_slice(),
            assignment.network_id.as_bytes().as_slice(),
        );
        let write = self.database.begin_write()?;
        {
            let mut accepted = write.open_table(ACCEPTED_ASSIGNMENTS)?;
            let mut histories = write.open_table(HISTORIES)?;
            let previous = accepted
                .get(key)?
                .map(|value| ron::from_str::<SnatAssignment>(value.value()))
                .transpose()?;
            if let Some(previous) = previous {
                ensure!(
                    histories.get(key)?.is_some(),
                    "missing address history for an accepted SNAT assignment"
                );
                if previous == *assignment {
                    return Ok(());
                }
                validate_assignment_reload(
                    std::slice::from_ref(&previous),
                    std::slice::from_ref(assignment),
                )?;
            } else {
                ensure!(
                    histories.get(key)?.is_none(),
                    "missing assignment for existing SNAT address history"
                );
                histories.insert(key, ron::to_string(&AddressHistory::default())?.as_str())?;
            }
            accepted.insert(key, ron::to_string(assignment)?.as_str())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Choose an address outside any outstanding hold. A failed Linux bind cannot consume
    /// an address because only publication makes it available for port translation.
    pub(crate) fn select(
        &self,
        assignment: &SnatAssignment,
        subnet: &str,
        prepared: &[IpAddr],
    ) -> Result<Selection> {
        let clock = RecoveryClock::now()?;
        let key = (
            self.node.as_bytes().as_slice(),
            assignment.network_id.as_bytes().as_slice(),
        );
        let write = self.database.begin_write()?;
        let result;
        {
            let mut table = write.open_table(HISTORIES)?;
            let mut local: AddressHistory = ron::from_str(
                table
                    .get(key)?
                    .context("missing local SNAT address history")?
                    .value(),
            )?;
            if local.held.is_empty() {
                return local.select(assignment, subnet, prepared);
            }

            local.expire_holds(clock);
            result = local.select(assignment, subnet, prepared)?;
            table.insert(key, ron::to_string(&local)?.as_str())?;
        }
        write.commit()?;
        Ok(result)
    }

    /// Record the pin name before creating the kernel pin. A crash at either step
    /// leaves enough information to remove the old map on the next start.
    pub(crate) fn record_ownership_map(&self, map: Uuid) -> Result<()> {
        let node = self.node.as_bytes().as_slice();
        let write = self.database.begin_write()?;
        {
            let mut owners = write.open_table(OWNERSHIP_MAPS)?;
            if let Some(owner) = owners.get(node)? {
                ensure!(
                    owner.value() == map.as_bytes(),
                    "NodePort ownership map changed during publication"
                );
                return Ok(());
            }
            owners.insert(node, map.as_bytes())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Save every address before the kernel can select it. The pin identifies the exact
    /// ownership map that can later prove which translated tuples still need protection.
    pub(crate) fn publish(&self, network: Uuid, ifindex: u32, addresses: &[IpAddr]) -> Result<()> {
        let node = self.node.as_bytes().as_slice();
        let key = (node, network.as_bytes().as_slice());
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(HISTORIES)?;
            let mut local: AddressHistory = ron::from_str(
                table
                    .get(key)?
                    .context("missing local SNAT assignment")?
                    .value(),
            )?;
            for &address in addresses {
                ensure!(
                    !local.held.contains_key(&address),
                    "SNAT address {address} is still reserved for old replies"
                );
                if let Some(previous) = local.published.insert(address, ifindex) {
                    ensure!(
                        previous == ifindex,
                        "SNAT address {address} still belongs to the previous private interface"
                    );
                }
            }
            table.insert(key, ron::to_string(&local)?.as_str())?;
        }
        write.commit()?;
        Ok(())
    }

    /// Forget the accepted grant list after a verified ownership change. Keep
    /// address history so a later rejoin still respects outstanding waits.
    pub(crate) fn release_assignment(&self, network: Uuid) -> Result<()> {
        let key = (
            self.node.as_bytes().as_slice(),
            network.as_bytes().as_slice(),
        );
        let write = self.database.begin_write()?;
        {
            let mut table = write.open_table(ACCEPTED_ASSIGNMENTS)?;
            if table.get(key)?.is_some() {
                let empty = SnatAssignment {
                    node_id: self.node,
                    network_id: network,
                    revision: 0,
                    cidrs: Vec::new(),
                };
                table.insert(key, ron::to_string(&empty)?.as_str())?;
            }
        }
        write.commit()?;
        Ok(())
    }

    /// Read the waits saved after endpoint withdrawal. The next owner can
    /// measure these durations without comparing clocks on different machines.
    pub(crate) fn remaining_waits(&self, network: Uuid) -> Result<BTreeMap<IpAddr, u64>> {
        let read = self.database.begin_read()?;
        let table = match read.open_table(HISTORIES) {
            Ok(table) => table,
            Err(redb::TableError::TableDoesNotExist(_)) => return Ok(BTreeMap::new()),
            Err(error) => return Err(error.into()),
        };
        let key = (
            self.node.as_bytes().as_slice(),
            network.as_bytes().as_slice(),
        );
        let Some(row) = table.get(key)? else {
            return Ok(BTreeMap::new());
        };

        let mut history: AddressHistory = ron::from_str(row.value())?;
        ensure!(
            history.published.is_empty(),
            "NodePort sources are still published"
        );
        history.expire_holds(RecoveryClock::now()?);
        Ok(history
            .held
            .into_iter()
            .map(|(ip, hold)| (ip, hold.remaining_ns))
            .collect())
    }

    /// Release idle addresses and save the last reuse deadline for each busy address.
    /// The controller has withdrawn the overlay's sockets and holds its realization lock.
    pub(crate) async fn withdraw(&self, network: Uuid) -> Result<()> {
        if self.recovered.get().is_none() {
            return Ok(());
        }
        let key = (
            self.node.as_bytes().as_slice(),
            network.as_bytes().as_slice(),
        );
        let mut history: AddressHistory = {
            let read = self.database.begin_read()?;
            let table = match read.open_table(HISTORIES) {
                Ok(table) => table,
                Err(redb::TableError::TableDoesNotExist(_)) => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let Some(value) = table.get(key)? else {
                return Ok(());
            };
            ron::from_str(value.value())?
        };
        if history.published.is_empty() {
            return Ok(());
        }

        // The scan can visit flows on every overlay. Run it on a blocking worker
        // after releasing the database transaction so other tasks can keep publishing.
        let deadlines = match self.ownership_map()? {
            Some(map) => {
                let interfaces: BTreeSet<_> = history.published.values().copied().collect();
                tokio::task::spawn_blocking(move || {
                    FlowDeadlines::read(&pin_path(map), |index| interfaces.contains(&index))
                })
                .await?
            }
            None => None,
        };

        history.finish(deadlines.as_ref(), RecoveryClock::now()?);
        let write = self.database.begin_write()?;
        write
            .open_table(HISTORIES)?
            .insert(key, ron::to_string(&history)?.as_str())?;
        write.commit()?;
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Selection {
    Address(IpAddr),
    Exhausted(AddressWait),
}

/// An exhausted assignment needs either another block or time for old replies to drain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressWait {
    AssignmentChange,
    Until(u64),
}

impl AddressWait {
    /// Retry after a known deadline. A configuration update clears either kind of wait.
    pub(crate) fn should_retry(self) -> Result<bool> {
        match self {
            Self::AssignmentChange => Ok(false),
            Self::Until(deadline) => Ok(RecoveryClock::now()?.now_ns >= deadline),
        }
    }
}

impl AddressHistory {
    /// The old sockets are closed. If their map was lost, start a full wait from that
    /// confirmed stop. An intact map lets each address use its own last flow deadline.
    fn finish(&mut self, deadlines: Option<&FlowDeadlines>, clock: RecoveryClock) {
        for (address, interface) in std::mem::take(&mut self.published) {
            let deadline = match deadlines {
                Some(flows) => flows.last_deadline(interface, address),
                None => clock.now_ns.saturating_add(maximum_drain_ns()),
            };
            if deadline > clock.now_ns {
                self.held.insert(address, clock.hold_until(deadline));
            }
        }
    }

    /// On the same boot, the kernel clock includes time spent between daemon runs.
    /// After a reboot, count the new uptime toward the last verified remaining wait.
    fn expire_holds(&mut self, clock: RecoveryClock) {
        self.held.retain(|_, hold| {
            if hold.boot != clock.boot {
                hold.boot = clock.boot;
                hold.deadline_ns = hold.remaining_ns;
            }
            hold.remaining_ns = hold.deadline_ns.saturating_sub(clock.now_ns);
            clock.now_ns < hold.deadline_ns
        });
    }

    /// Visit at most one candidate per unavailable address, even for an IPv6 assignment.
    fn select(
        &self,
        assignment: &SnatAssignment,
        subnet: &str,
        prepared: &[IpAddr],
    ) -> Result<Selection> {
        let overlay = CidrBlock::parse(subnet).map_err(anyhow::Error::msg)?;
        let unavailable: BTreeSet<_> = prepared
            .iter()
            .chain(self.published.keys())
            .chain(self.held.keys())
            .copied()
            .collect();
        for cidr in &assignment.cidrs {
            let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
            let Some((first, last)) = usable_address_bounds(overlay, block) else {
                continue;
            };
            if let Some(address) = (first..=last)
                .map(|offset| block.address_at(offset))
                .find(|ip| !unavailable.contains(ip))
            {
                return Ok(Selection::Address(address));
            }
        }

        let retry_at_ns = self.held.values().map(|hold| hold.deadline_ns).min();
        Ok(Selection::Exhausted(
            retry_at_ns.map_or(AddressWait::AssignmentChange, AddressWait::Until),
        ))
    }
}

impl RecoveryClock {
    /// Associate a verified deadline with the boot whose clock produced it.
    fn hold_until(self, deadline_ns: u64) -> AddressHold {
        AddressHold {
            boot: self.boot,
            deadline_ns,
            remaining_ns: deadline_ns.saturating_sub(self.now_ns),
        }
    }
}

#[cfg(test)]
mod tests;
