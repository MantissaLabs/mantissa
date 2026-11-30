use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{Context, Result};
use nlink::netlink::link::VethLink;
use nlink::netlink::namespace::{CreateOptions, Netns};
use nlink::netlink::nftables::{BaseChain, Chain, Family, FilterHook, Priority, Rule};
use nlink::netlink::{Connection, Nftables, Route};
use uuid::Uuid;

use super::{SnatAssignment, endpoint_mac, first_usable_address};
use crate::network::defaults::CidrBlock;
use crate::network::types::NetworkSpecValue;

const PEER: &str = "snat0";
const TABLE: &str = "mantissa_snat";

/// Prepare the private return endpoint before advertising it in overlay forwarding.
/// Stage one address from each installed block so provisioning can test local growth.
pub(crate) async fn prepare(
    network: &NetworkSpecValue,
    assignment: &SnatAssignment,
    bridge: &str,
    mtu: u32,
    prefix: u8,
) -> Result<Vec<IpAddr>> {
    let addresses = first_addresses(network, assignment)?;
    if addresses.is_empty() {
        return Ok(addresses);
    }

    let name = namespace_name(network.id);
    let namespace = match Netns::open(&name) {
        Ok(namespace) => namespace,
        Err(error) if error.is_not_found() => {
            // A daemon in its own mount namespace can leave the name behind
            // without a live network namespace when it exits.
            Netns::create_with(&name, CreateOptions::new().reclaim_stale(true))?
        }
        Err(error) => return Err(error.into()),
    };
    install_input_filter(&namespace).await?;

    let port = bridge_port(network.id);
    let root = Connection::<Route>::new()?;
    let private = Connection::<Route>::new_in(&namespace)?;
    if root.get_link_by_name(port.as_str()).await?.is_none() {
        root.add_link(VethLink::new(&port, PEER).peer_netns_fd(&namespace))
            .await?;
    }
    private
        .set_link_address(PEER, endpoint_mac(network.id, assignment.node_id))
        .await?;
    private.set_link_mtu(PEER, mtu).await?;
    root.set_link_mtu(port.as_str(), mtu).await?;
    root.set_link_master(port.as_str(), bridge).await?;

    // The inventory already establishes exclusive ownership. Turn off DAD on this
    // private link so it cannot delay readiness while the publisher is partitioned.
    namespace.run(|| -> std::io::Result<()> {
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "0")?;
        std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "0")?;
        std::fs::write("/proc/sys/net/ipv6/conf/snat0/accept_dad", "0")?;
        Ok(())
    })??;
    let installed: HashSet<_> = private
        .get_addresses_by_name(PEER)
        .await?
        .iter()
        .filter_map(|entry| entry.primary_address().copied())
        .collect();
    for address in &addresses {
        if installed.contains(address) {
            continue;
        }
        private
            .add_address_by_name(PEER, *address, prefix)
            .await
            .context("assign a private SNAT address")?;
    }

    private.set_link_up(PEER).await?;
    root.set_link_up(port.as_str()).await?;
    Ok(addresses)
}

/// Release the named namespace after its publisher is removed from forwarding.
pub(crate) fn remove(network_id: Uuid) -> Result<()> {
    match Netns::open(&namespace_name(network_id)) {
        Ok(namespace) => Ok(namespace.delete()?),
        Err(error) if error.is_not_found() => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Choose one usable address per block without expanding an IPv6 prefix.
fn first_addresses(network: &NetworkSpecValue, assignment: &SnatAssignment) -> Result<Vec<IpAddr>> {
    let overlay = CidrBlock::parse(&network.subnet_cidr).map_err(anyhow::Error::msg)?;
    let mut addresses = Vec::new();
    for cidr in &assignment.cidrs {
        let block = CidrBlock::parse(cidr).map_err(anyhow::Error::msg)?;
        if let Some(address) = first_usable_address(overlay, block) {
            addresses.push(address);
        }
    }

    Ok(addresses)
}

/// Keep unmatched traffic away from the namespace's TCP and UDP stacks, even
/// while the daemon or the classifier is absent.
async fn install_input_filter(namespace: &Netns) -> Result<()> {
    let connection = Connection::<Nftables>::new_in(namespace)?;
    let mut transaction = connection.transaction();
    if connection
        .list_tables_in(Family::Inet)
        .await?
        .iter()
        .any(|table| table.name == TABLE)
    {
        transaction = transaction.del_table(TABLE, Family::Inet);
    }

    let chain = Chain::new(TABLE, "input")?
        .family(Family::Inet)
        .base(BaseChain::filter(FilterHook::Input, Priority::Filter));
    transaction
        .add_table(TABLE, Family::Inet)
        .add_chain(chain)
        .add_rule(
            Rule::new(TABLE, "input")
                .family(Family::Inet)
                .match_l4proto(libc::IPPROTO_TCP as u8)
                .drop(),
        )
        .add_rule(
            Rule::new(TABLE, "input")
                .family(Family::Inet)
                .match_l4proto(libc::IPPROTO_UDP as u8)
                .drop(),
        )
        .commit(&connection)
        .await?;
    Ok(())
}

/// Name the private namespace after the complete overlay identity.
fn namespace_name(network: Uuid) -> String {
    format!("mantissa-snat-{}", network.simple())
}

/// Name the bridge-facing veth within the kernel's interface length limit.
fn bridge_port(network: Uuid) -> String {
    let hash = blake3::hash(network.as_bytes()).to_hex();
    format!("mnsn-{}", &hash[..10])
}
