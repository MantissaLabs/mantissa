use std::net::IpAddr;

use anyhow::{Context, Result};
use nlink::netlink::link::VethLink;
use nlink::netlink::namespace::{CreateOptions, Netns};
use nlink::netlink::nftables::{BaseChain, Chain, Family, FilterHook, Priority, Rule};
use nlink::netlink::{Connection, Nftables, Route};
use uuid::Uuid;

const PEER: &str = "snat0";
const TABLE: &str = "mantissa_snat";

/// Prepare the private return endpoint before advertising it in overlay forwarding.
/// The caller has recorded the source address before installing it here.
pub(crate) async fn prepare(
    network_id: Uuid,
    mac: [u8; 6],
    address: IpAddr,
    bridge: &str,
    mtu: u32,
    prefix: u8,
) -> Result<()> {
    let name = namespace_name(network_id);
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

    let port = super::bridge_interface(network_id);
    let root = Connection::<Route>::new()?;
    let private = Connection::<Route>::new_in(&namespace)?;
    if root.get_link_by_name(port.as_str()).await?.is_none() {
        root.add_link(VethLink::new(&port, PEER).peer_netns_fd(&namespace))
            .await?;
    }
    private.set_link_address(PEER, mac).await?;
    private.set_link_mtu(PEER, mtu).await?;
    root.set_link_mtu(port.as_str(), mtu).await?;
    root.set_link_master(port.as_str(), bridge).await?;

    namespace.run(|| -> std::io::Result<()> {
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "0")?;
        std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "0")?;

        // Provisioning establishes exclusive ownership of IPv6 addresses. Skip
        // duplicate address detection so it cannot delay readiness. An IPv4-only
        // link with an MTU below 1280 may have no per-link IPv6 settings.
        if address.is_ipv6() {
            std::fs::write("/proc/sys/net/ipv6/conf/snat0/accept_dad", "0")?;
        }
        Ok(())
    })??;
    let installed = private
        .get_addresses_by_name(PEER)
        .await?
        .iter()
        .any(|entry| entry.primary_address() == Some(&address));
    if !installed {
        private
            .add_address_by_name(PEER, address, prefix)
            .await
            .context("assign a private SNAT address")?;
    }

    private.set_link_up(PEER).await?;
    root.set_link_up(port.as_str()).await?;
    Ok(())
}

/// Release the named namespace after its publisher is removed from forwarding.
pub(crate) fn remove(network_id: Uuid) -> Result<()> {
    match Netns::open(&namespace_name(network_id)) {
        Ok(namespace) => Ok(namespace.delete()?),
        Err(error) if error.is_not_found() => Ok(()),
        Err(error) => Err(error.into()),
    }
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
