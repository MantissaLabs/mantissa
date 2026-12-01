//! Address reservations shared by network creation, provisioning and the overlay allocators.

use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, anyhow, bail};
#[cfg(any(target_os = "linux", test))]
use mantissa_store::database::Database;
#[cfg(any(target_os = "linux", test))]
use redb::{ReadableTable, TableDefinition};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::defaults::{CidrBlock, CidrOverlapIndex};
use super::types::NetworkDriver;

#[cfg(target_os = "linux")]
pub(crate) mod activation;
#[cfg(target_os = "linux")]
pub(crate) mod endpoint;
mod inventory;
pub mod migration;

pub use inventory::SnatInventory;

#[cfg(any(target_os = "linux", test))]
const ACCEPTED_ASSIGNMENTS: TableDefinition<(&[u8], &[u8]), &str> =
    TableDefinition::new("accepted-snat-assignments");

/// Remember the accepted revision across daemon restarts before programming addresses.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn record_local_assignment(
    database: &Database,
    assignment: &SnatAssignment,
) -> Result<()> {
    let node = assignment.node_id.as_bytes().as_slice();
    let network = assignment.network_id.as_bytes().as_slice();
    let write = database.begin_write()?;
    {
        let mut assignments = write.open_table(ACCEPTED_ASSIGNMENTS)?;
        if let Some(value) = assignments.get((node, network))? {
            let accepted: SnatAssignment = ron::from_str(value.value())?;
            if accepted == *assignment {
                return Ok(());
            }
            validate_assignment_reload(
                std::slice::from_ref(&accepted),
                std::slice::from_ref(assignment),
            )?;
        }
        let rendered = ron::to_string(assignment)?;
        assignments.insert((node, network), rendered.as_str())?;
    }

    write.commit()?;
    Ok(())
}

/// Name the bridge-side port that carries traffic for the private source endpoint.
pub fn bridge_interface(network: Uuid) -> String {
    let hash = blake3::hash(network.as_bytes()).to_hex();
    format!("mnsn-{}", &hash[..10])
}

/// Derive the forwarding MAC separately from the ordinary host-access identity.
pub(crate) fn endpoint_mac(network_id: Uuid, node_id: Uuid) -> [u8; 6] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"nodeport-private-endpoint");
    hash.update(network_id.as_bytes());
    hash.update(node_id.as_bytes());
    let mut mac = [0x02, 0, 0, 0, 0, 0];
    mac[1..].copy_from_slice(&hash.finalize().as_bytes()[..5]);
    mac
}

/// One publisher's complete assignment as rendered by deployment provisioning.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnatAssignment {
    pub network_id: Uuid,
    pub node_id: Uuid,
    pub revision: u64,
    pub cidrs: Vec<String>,
}

impl SnatAssignment {
    /// Check the reserved ranges before the publisher can activate any address.
    pub(crate) fn validate_for(&self, node_id: Uuid, reservation: &[String]) -> Result<()> {
        if self.node_id != node_id {
            bail!(
                "SNAT assignment for network {} belongs to another node",
                self.network_id
            );
        }
        for cidr in &self.cidrs {
            assignment_block(cidr, reservation)?;
        }
        Ok(())
    }
}

/// Catch ambiguous or overlapping assignments before accepting the daemon configuration.
pub(crate) fn validate_assignments(assignments: &[SnatAssignment]) -> Result<()> {
    let mut networks = HashSet::new();
    for assignment in assignments {
        if assignment.revision == 0 {
            bail!(
                "SNAT assignment for network {} requires a positive revision",
                assignment.network_id
            );
        }
        if !networks.insert(assignment.network_id) {
            bail!(
                "network {} has multiple SNAT assignments",
                assignment.network_id
            );
        }

        let mut index = CidrOverlapIndex::new();
        for cidr in &assignment.cidrs {
            let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
            if block.canonical() != *cidr {
                bail!("SNAT assignment prefix {cidr} must be canonical");
            }
            if index.overlap_count(block) > 0 {
                bail!("SNAT assignment prefix {cidr} overlaps another block");
            }
            index.insert(block);
        }
    }
    Ok(())
}

/// Keep the last accepted blocks when a reload carries an outdated or partial assignment.
pub(crate) fn validate_assignment_reload(
    current: &[SnatAssignment],
    next: &[SnatAssignment],
) -> Result<()> {
    let by_network: HashMap<_, _> = next.iter().map(|entry| (entry.network_id, entry)).collect();
    for installed in current {
        let candidate = by_network.get(&installed.network_id).with_context(|| {
            format!(
                "SNAT assignment for network {} was removed",
                installed.network_id
            )
        })?;
        if candidate.node_id != installed.node_id || candidate.revision < installed.revision {
            bail!(
                "stale or conflicting SNAT assignment for network {}",
                installed.network_id
            );
        }
        let installed_blocks: HashSet<_> = installed.cidrs.iter().collect();
        let candidate_blocks = candidate.cidrs.iter().collect();
        if !installed_blocks.is_subset(&candidate_blocks) {
            bail!(
                "SNAT assignment for network {} cannot remove blocks on reload",
                installed.network_id
            );
        }
        if candidate.revision == installed.revision && installed_blocks != candidate_blocks {
            bail!(
                "SNAT assignment for network {} changed without a new revision",
                installed.network_id
            );
        }
    }
    Ok(())
}

/// Parse an assignment block before the publisher uses addresses from it.
fn assignment_block(cidr: &str, reservation: &[String]) -> Result<CidrBlock> {
    let block = CidrBlock::parse(cidr).map_err(|error| anyhow!(error))?;
    if block.canonical() != cidr {
        bail!("SNAT assignment prefix {cidr} must be canonical");
    }
    for reserved in reservation {
        let prefix = CidrBlock::parse(reserved).map_err(|error| anyhow!(error))?;
        if prefix.contains(block) {
            return Ok(block);
        }
    }

    bail!("SNAT block {cidr} is outside the network reservation")
}

/// Skip the overlay's first address and its IPv4 broadcast address.
fn usable_address_bounds(overlay: CidrBlock, block: CidrBlock) -> Option<(u128, u128)> {
    let (network_start, network_end) = overlay.bounds();
    let (first, last) = block.bounds();
    let first = first.max(network_start.checked_add(1)?);
    let last = if overlay.address_bits() == 32 {
        last.min(network_end.checked_sub(1)?)
    } else {
        last.min(network_end)
    };

    (first <= last).then_some((first, last))
}

/// Normalize one overlay's SNAT space before it becomes visible to address writers.
pub fn validate_reservation(
    subnet: &str,
    driver: NetworkDriver,
    cidrs: &[String],
) -> Result<Vec<String>> {
    if cidrs.is_empty() {
        return Ok(Vec::new());
    }
    if driver != NetworkDriver::Vxlan {
        bail!("SNAT address reservations require a VXLAN network");
    }

    let overlay = CidrBlock::parse(subnet).map_err(|error| anyhow!(error))?;
    let (first, last) = overlay.bounds();
    let mut available = last - first;
    let mut index = CidrOverlapIndex::new();
    let mut normalized = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        let block = CidrBlock::parse(cidr).map_err(|error| anyhow!(error))?;
        if !overlay.contains(block) || overlay == block {
            bail!("SNAT reservation {cidr} must fit inside and leave space in overlay {subnet}");
        }
        if index.overlap_count(block) > 0 {
            bail!("SNAT reservation {cidr} overlaps another reserved prefix");
        }

        let (start, end) = block.bounds();
        available = available
            .checked_sub(end - start + 1)
            .ok_or_else(|| anyhow!("SNAT reservations leave no space in overlay {subnet}"))?;
        index.insert(block);
        normalized.push(block.canonical());
    }

    normalized.sort_unstable();
    Ok(normalized)
}

/// Take the deployment's default slice of a new VXLAN network. A small subnet
/// can be created without SNAT space and provisioned explicitly when it fits.
pub(crate) fn default_reservation(subnet: &str, driver: NetworkDriver) -> Result<Vec<String>> {
    if driver != NetworkDriver::Vxlan {
        return Ok(Vec::new());
    }

    let overlay = CidrBlock::parse(subnet).map_err(|error| anyhow!(error))?;
    let (first, last) = overlay.bounds();
    if last - first < 15 {
        return Ok(Vec::new());
    }

    let prefix_bits = crate::config::global_config()
        .network
        .nodeport
        .default_snat_prefix_bits;
    let reservation = overlay
        .tail(prefix_bits)
        .ok_or_else(|| anyhow!("default SNAT reservation does not fit in overlay {subnet}"))?;
    Ok(vec![reservation.canonical()])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An older file can return after a restart. The publisher must still remember
    /// the latest revision and the blocks it was allowed to use.
    #[test]
    fn snat_publisher_remembers_accepted_assignment_after_restart() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("accepted.redb");
        let first = SnatAssignment {
            network_id: Uuid::new_v4(),
            node_id: Uuid::new_v4(),
            revision: 1,
            cidrs: vec!["10.0.0.192/29".to_owned()],
        };
        let mut appended = first.clone();
        appended.revision += 1;
        appended.cidrs.push("10.0.0.200/29".to_owned());

        let database = Database::create(&path)?;
        record_local_assignment(&database, &first)?;
        record_local_assignment(&database, &appended)?;
        drop(database);

        let database = Database::open(&path)?;
        assert!(
            record_local_assignment(&database, &first).is_err(),
            "a stale configuration must remain invalid after a restart"
        );
        record_local_assignment(&database, &appended)?;
        Ok(())
    }
}
