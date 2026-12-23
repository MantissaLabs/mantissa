use std::net::IpAddr;

use crate::network::addressing::interface_index;
use anyhow::{Context, Result};
use nlink::netlink::link::VethLink;
use nlink::netlink::namespace::{CreateOptions, Netns};
use nlink::netlink::nftables::{BaseChain, Chain, Family, FilterHook, Priority, Rule};
use nlink::netlink::{Connection, Nftables, Route};
use uuid::Uuid;

const PEER: &str = "snat0";
const TABLE: &str = "mantissa_snat";

/// Prepare the private return link for overlay forwarding. The link must still
/// match the interface used to select addresses so replies reach the right flows.
pub(crate) async fn prepare_link(
    network_id: Uuid,
    current_interface: Option<u32>,
    mac: [u8; 6],
    bridge: &str,
    mtu: u32,
    ipv6: bool,
) -> Result<u32> {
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

    if current_interface.is_none() {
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
        if ipv6 {
            std::fs::write("/proc/sys/net/ipv6/conf/snat0/accept_dad", "0")?;
        }
        Ok(())
    })??;
    private.set_link_up(PEER).await?;
    root.set_link_up(port.as_str()).await?;

    let index = interface_index(&port)?.context("private SNAT link disappeared")?;

    // A replacement during setup needs a fresh check for delayed replies.
    anyhow::ensure!(
        current_interface.is_none_or(|previous| previous == index),
        "private SNAT link changed during setup"
    );

    Ok(index)
}

/// Add addresses to the existing endpoint without rebuilding its link or filter.
pub(crate) async fn add_addresses(
    network_id: Uuid,
    addresses: &[IpAddr],
    prefix: u8,
) -> Result<()> {
    let namespace = Netns::open(&namespace_name(network_id))?;
    let private = Connection::<Route>::new_in(&namespace)?;
    install_addresses(&private, addresses, prefix).await
}

/// Keep installed addresses intact and confirm the new ones before eBPF can
/// send traffic from them. A retry can reuse an address that Linux already added.
async fn install_addresses(
    private: &Connection<Route>,
    addresses: &[IpAddr],
    prefix: u8,
) -> Result<()> {
    let mut installed = private.get_addresses_by_name(PEER).await?;
    let mut changed = false;
    for &address in addresses {
        if installed
            .iter()
            .all(|entry| entry.primary_address() != Some(&address))
        {
            private
                .add_address_by_name(PEER, address, prefix)
                .await
                .context("assign a private SNAT address")?;
            changed = true;
        }
    }

    if changed {
        installed = private.get_addresses_by_name(PEER).await?;
        anyhow::ensure!(
            addresses.iter().all(|address| installed
                .iter()
                .any(|entry| entry.primary_address() == Some(address))),
            "private SNAT addresses are missing after installation"
        );
    }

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
