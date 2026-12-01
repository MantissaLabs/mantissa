//! Keep a publisher from reusing a source address after losing its flow maps.

use std::collections::BTreeSet;
use std::net::IpAddr;

use anyhow::{Context, Result};
use mantissa_store::database::Database;
use redb::{ReadableTable, TableDefinition};

use super::{SnatAssignment, usable_address_bounds};
use crate::network::defaults::CidrBlock;

const ACTIVATIONS: TableDefinition<(&[u8], &[u8]), &str> =
    TableDefinition::new("snat-address-activations");

/// Choose a fresh address when the publisher starts or needs more ports. The
/// persisted history excludes addresses used by old processes because backend
/// connections can survive a restart of the publisher.
pub(crate) fn select(
    database: &Database,
    assignment: &SnatAssignment,
    subnet: &str,
) -> Result<Option<IpAddr>> {
    let blocks = assignment
        .cidrs
        .iter()
        .map(|cidr| CidrBlock::parse(cidr).map_err(anyhow::Error::msg))
        .collect::<Result<Vec<_>>>()?;
    let overlay = CidrBlock::parse(subnet).map_err(anyhow::Error::msg)?;
    let key = (
        assignment.node_id.as_bytes().as_slice(),
        assignment.network_id.as_bytes().as_slice(),
    );

    let write = database.begin_write()?;
    let address;
    {
        let mut table = write.open_table(ACTIVATIONS)?;
        let mut used = match table.get(key)? {
            Some(value) => {
                ron::from_str(value.value()).context("read past source address activations")?
            }
            None => BTreeSet::new(),
        };

        let Some(unused) = first_unused_address(overlay, &blocks, &used) else {
            return Ok(None);
        };
        address = unused;
        used.insert(address);
        let recorded = ron::to_string(&used)?;
        table.insert(key, recorded.as_str())?;
    }
    write.commit()?;

    Ok(Some(address))
}

/// Find the first unused address in the assigned blocks. Keep unused blocks
/// available for future requests until the publisher needs another address.
fn first_unused_address(
    overlay: CidrBlock,
    blocks: &[CidrBlock],
    used: &BTreeSet<IpAddr>,
) -> Option<IpAddr> {
    blocks.iter().find_map(|&block| {
        let (first, last) = usable_address_bounds(overlay, block)?;

        // Stop at the first unused address. This visits at most one candidate
        // per recorded address before finding it, even for a large IPv6 prefix.
        (first..=last)
            .map(|offset| block.address_at(offset))
            .find(|ip| !used.contains(ip))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Once the last unused address is taken, the publisher must leave old addresses reserved.
    #[test]
    fn restart_leaves_previously_used_addresses_reserved() {
        let overlay = CidrBlock::parse("10.42.0.0/24").expect("valid overlay prefix");
        let block = CidrBlock::parse("10.42.0.192/31").expect("valid publisher block");
        let mut used = BTreeSet::new();

        let first = first_unused_address(overlay, &[block], &used).expect("first source address");
        used.insert(first);
        let after_restart =
            first_unused_address(overlay, &[block], &used).expect("unused replacement address");
        used.insert(after_restart);
        let exhausted = first_unused_address(overlay, &[block], &used);

        assert_eq!(first, IpAddr::from([10, 42, 0, 192]));
        assert_eq!(after_restart, IpAddr::from([10, 42, 0, 193]));
        assert!(
            exhausted.is_none(),
            "old addresses may still receive replies"
        );
    }
}
