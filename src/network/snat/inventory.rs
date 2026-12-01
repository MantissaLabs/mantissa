use std::fs::OpenOptions;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use mantissa_store::database::Database;
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::{SnatAssignment, assignment_block, usable_address_bounds};
use crate::network::defaults::CidrBlock;

const ASSIGNMENTS: TableDefinition<(&[u8], &[u8]), &str> = TableDefinition::new("snat-assignments");
const BLOCKS: TableDefinition<BlockKey<'_>, BlockRecord<'_>> = TableDefinition::new("snat-blocks");
const REQUESTS: TableDefinition<&[u8], &str> = TableDefinition::new("snat-requests");

// Sort by network UUID, address width, and the first address in the block.
type BlockKey<'a> = (&'a [u8], u8, u128);

// Store the last address, owner's UUID, and the reuse deadline. Active blocks
// have a deadline of zero and can only be released through retirement.
type BlockRecord<'a> = (u128, &'a [u8], u64);

// Reuse follows the longest window in the NodePort plan, including TCP.
const BLOCK_REUSE_SECONDS: u64 = 240;

/// One inventory is owned by the deployment's provisioning job. The address
/// index and retry record are committed in the same transaction as the assignment.
pub struct SnatInventory {
    database: Database,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
struct Request {
    network_id: Uuid,
    node_id: Uuid,
    cidr: String,
    action: AddressAction,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
enum AddressAction {
    Assign,
    Retire { fence_evidence: String },
}

#[derive(Deserialize, Serialize)]
struct AppliedRequest {
    request: Request,
    assignment: SnatAssignment,
}

impl SnatInventory {
    /// Initialize explicitly so a missing inventory never silently starts issuing blocks again.
    pub fn initialize(path: &Path) -> Result<Self> {
        OpenOptions::new().write(true).create_new(true).open(path)?;
        let database = Database::create(path)?;
        let write = database.begin_write()?;
        write.open_table(ASSIGNMENTS)?;
        write.open_table(BLOCKS)?;
        write.open_table(REQUESTS)?;
        write.commit()?;
        Ok(Self { database })
    }

    /// Open a previously initialized inventory before handling any provisioning request.
    pub fn open(path: &Path) -> Result<Self> {
        let database = Database::open(path).context("open the deployment's SNAT inventory")?;
        let read = database.begin_read()?;
        read.open_table(ASSIGNMENTS)?;
        read.open_table(BLOCKS)?;
        read.open_table(REQUESTS)?;
        drop(read);
        Ok(Self { database })
    }

    /// Append a block from the overlay's reservation to one publisher's assignment.
    /// A repeated request returns the assignment committed by the original operation.
    pub fn assign(
        &self,
        request_id: Uuid,
        network_id: Uuid,
        node_id: Uuid,
        cidr: &str,
        subnet: &str,
        reservation: &[String],
    ) -> Result<SnatAssignment> {
        let block = assignment_block(cidr, reservation)?;
        let overlay = CidrBlock::parse(subnet).map_err(anyhow::Error::msg)?;
        if !overlay.contains(block) || usable_address_bounds(overlay, block).is_none() {
            bail!("SNAT block {cidr} has no usable source address in overlay {subnet}");
        }

        let request = Request {
            network_id,
            node_id,
            cidr: block.canonical(),
            action: AddressAction::Assign,
        };
        self.apply(request_id, request, block, current_seconds()?)
    }

    /// Retire a block only after provisioning has fenced its former owner and
    /// withdrawn its forwarding entries. An elapsed heartbeat is insufficient.
    pub fn retire(
        &self,
        request_id: Uuid,
        network_id: Uuid,
        node_id: Uuid,
        cidr: &str,
        fence_evidence: &str,
    ) -> Result<SnatAssignment> {
        if fence_evidence.trim().is_empty() {
            bail!("retiring an SNAT block requires evidence of fencing and withdrawal");
        }

        let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
        let request = Request {
            network_id,
            node_id,
            cidr: block.canonical(),
            action: AddressAction::Retire {
                fence_evidence: fence_evidence.to_owned(),
            },
        };
        self.apply(request_id, request, block, current_seconds()?)
    }

    /// Render only the selected publisher's assignments for installation by provisioning.
    pub fn assignments(&self, node_id: Uuid) -> Result<Vec<SnatAssignment>> {
        let node = node_id.as_bytes().as_slice();
        let read = self.database.begin_read()?;
        let assignments = read.open_table(ASSIGNMENTS)?;
        let first = (node, Uuid::nil());
        let last = (node, Uuid::max());
        let start = (first.0, first.1.as_bytes().as_slice());
        let end = (last.0, last.1.as_bytes().as_slice());

        assignments
            .range(start..=end)?
            .map(|row| Ok(ron::from_str(row?.1.value())?))
            .collect()
    }

    /// Render the complete value for network.nodeport.snat_assignments in daemon RON.
    pub fn render(&self, node_id: Uuid) -> Result<String> {
        let assignments = self.assignments(node_id)?;
        Ok(ron::ser::to_string_pretty(
            &assignments,
            ron::ser::PrettyConfig::default(),
        )?)
    }

    /// Keep retries, address ownership and the configuration revision in one durable transaction.
    fn apply(
        &self,
        request_id: Uuid,
        request: Request,
        block: CidrBlock,
        now: u64,
    ) -> Result<SnatAssignment> {
        let network = request.network_id.as_bytes().as_slice();
        let node = request.node_id.as_bytes().as_slice();
        let key = request_id.as_bytes().as_slice();
        let write = self.database.begin_write()?;
        let assignment = {
            let mut requests = write.open_table(REQUESTS)?;
            if let Some(previous) = requests.get(key)? {
                let applied: AppliedRequest = ron::from_str(previous.value())?;
                if applied.request != request {
                    bail!("SNAT request {request_id} was already used for a different operation");
                }
                return Ok(applied.assignment);
            }

            let mut assignments = write.open_table(ASSIGNMENTS)?;
            let mut assignment = match assignments.get((node, network))? {
                Some(value) => ron::from_str(value.value())?,
                None => SnatAssignment {
                    network_id: request.network_id,
                    node_id: request.node_id,
                    revision: 0,
                    cidrs: Vec::new(),
                },
            };

            let mut blocks = write.open_table(BLOCKS)?;
            let (first, last) = block.bounds();
            let family = block.address_bits();
            let address_key = (network, family, first);

            if matches!(request.action, AddressAction::Retire { .. }) {
                let previous = blocks
                    .get(address_key)?
                    .context("SNAT block is not assigned")?;
                let (end, owner, reusable_at) = previous.value();
                if end != last || owner != node || reusable_at != 0 {
                    bail!(
                        "SNAT block {} is not active on {}",
                        request.cidr,
                        request.node_id
                    );
                }
                drop(previous);

                let reusable_at = now
                    .checked_add(BLOCK_REUSE_SECONDS)
                    .context("SNAT block reuse deadline overflowed")?;
                blocks.insert(address_key, (last, node, reusable_at))?;
                assignment.cidrs.retain(|cidr| cidr != &request.cidr);
            } else {
                // Find the latest block that starts before the request ends. If
                // it ends before the request starts, all earlier blocks do too.
                if let Some(row) = blocks
                    .range((network, family, 0)..=(network, family, last))?
                    .next_back()
                {
                    let (previous_key, value) = row?;
                    let previous_first = previous_key.value().2;
                    let (previous_last, _, reusable_at) = value.value();
                    let overlaps = previous_last >= first;
                    let same_block = previous_first == first && previous_last == last;
                    let reuse_window_elapsed = reusable_at != 0 && now >= reusable_at;

                    if overlaps && !(same_block && reuse_window_elapsed) {
                        bail!(
                            "SNAT block {} overlaps an assigned or retired block",
                            request.cidr
                        );
                    }
                }

                blocks.insert(address_key, (last, node, 0))?;
                assignment.cidrs.push(request.cidr.clone());
                assignment.cidrs.sort_unstable();
            }

            assignment.revision = assignment
                .revision
                .checked_add(1)
                .context("SNAT assignment revision overflowed")?;
            let rendered = ron::to_string(&assignment)?;
            assignments.insert((node, network), rendered.as_str())?;
            let applied = ron::to_string(&AppliedRequest {
                request,
                assignment: assignment.clone(),
            })?;
            requests.insert(key, applied.as_str())?;
            assignment
        };

        write.commit()?;
        Ok(assignment)
    }
}

/// Measure retirement from when the provisioning job records the completed fence.
fn current_seconds() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Retry after reopening the inventory and verify a competing owner cannot claim a prefix.
    #[test]
    fn snat_inventory_recovers_issued_blocks_and_requests() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("inventory.redb");
        let overlay = Uuid::new_v4();
        let publisher = Uuid::new_v4();
        let request = Uuid::new_v4();
        let subnet = "10.0.0.0/24";
        let reserved = vec!["10.0.0.192/26".to_owned()];

        let inventory = SnatInventory::initialize(&path)?;
        let assigned = inventory.assign(
            request,
            overlay,
            publisher,
            "10.0.0.192/29",
            subnet,
            &reserved,
        )?;
        drop(inventory);

        let inventory = SnatInventory::open(&path)?;
        assert_eq!(
            inventory.assign(
                request,
                overlay,
                publisher,
                "10.0.0.192/29",
                subnet,
                &reserved
            )?,
            assigned,
            "replaying the committed request must return its original revision"
        );
        assert!(
            inventory
                .assign(
                    Uuid::new_v4(),
                    overlay,
                    Uuid::new_v4(),
                    "10.0.0.192/30",
                    subnet,
                    &reserved
                )
                .is_err(),
            "a second publisher cannot claim part of an assigned block"
        );
        assert!(
            inventory
                .assign(
                    Uuid::new_v4(),
                    overlay,
                    publisher,
                    "10.0.0.0/29",
                    subnet,
                    &reserved
                )
                .is_err(),
            "provisioning must never assign addresses outside the overlay reservation"
        );
        let updated = inventory.assign(
            Uuid::new_v4(),
            overlay,
            publisher,
            "10.0.0.200/29",
            subnet,
            &reserved,
        )?;

        assert_eq!(updated.revision, 2);
        assert_eq!(inventory.assignments(publisher)?, vec![updated]);
        Ok(())
    }

    /// Keep the block exclusive through the complete reuse window after a recorded fence.
    #[test]
    fn snat_inventory_reuses_block_only_after_retirement() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let inventory = SnatInventory::initialize(&directory.path().join("inventory.redb"))?;
        let overlay = Uuid::new_v4();
        let old_owner = Uuid::new_v4();
        let new_owner = Uuid::new_v4();
        let cidr = "fd42::/112";
        let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
        let request_for = |node_id, action| Request {
            network_id: overlay,
            node_id,
            cidr: cidr.to_owned(),
            action,
        };

        let claim = |node_id| request_for(node_id, AddressAction::Assign);
        inventory.apply(Uuid::new_v4(), claim(old_owner), block, 100)?;
        assert!(
            inventory
                .apply(Uuid::new_v4(), claim(new_owner), block, 10_000)
                .is_err(),
            "elapsed time cannot free an active block"
        );

        inventory.apply(
            Uuid::new_v4(),
            request_for(
                old_owner,
                AddressAction::Retire {
                    fence_evidence: "host removed and forwarding withdrawn".to_owned(),
                },
            ),
            block,
            200,
        )?;
        assert!(
            inventory
                .apply(Uuid::new_v4(), claim(new_owner), block, 439)
                .is_err(),
            "the block must remain held while delayed packets may arrive"
        );

        inventory.apply(Uuid::new_v4(), claim(new_owner), block, 440)?;
        assert_eq!(inventory.assignments(new_owner)?[0].cidrs, vec![cidr]);
        Ok(())
    }
}
