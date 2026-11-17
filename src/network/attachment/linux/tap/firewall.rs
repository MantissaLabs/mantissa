use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, ensure};
use nlink::netlink::nftables::{
    BaseChain, Chain, ChainName, CtDirection, CtState, Family, FilterHook, NatHook, Priority, Rule,
    Transaction,
};
use nlink::netlink::{Connection, Nftables};
use uuid::Uuid;

use crate::network::naming::host_access_host_iface_name;

use super::{AttachmentProvisioningRequest, RuntimeTapTarget};

const INPUT: &str = "input";
const GUEST: &str = "guest";
const FORWARD: &str = "forward";
const NAT: &str = "postrouting";

/// Names rules after the launch and attachment so cleanup cannot remove a replacement's rules.
fn table(attachment: Uuid, target: &RuntimeTapTarget) -> String {
    format!(
        "mantissa_tap_{}_{}",
        attachment.simple(),
        target.launch_id.simple()
    )
}

/// Limits guest access to host sockets. Replies to connections the host opened
/// remain valid, including probes from the same address as the DNS resolver.
pub(super) async fn ensure(
    request: &AttachmentProvisioningRequest<'_>,
    target: &RuntimeTapTarget,
) -> Result<()> {
    let network = request.network;
    let table = table(network.attachment_id, target);
    let address = network.address;
    let prefix = if address.is_ipv4() { 32 } else { 128 };
    let from_guest = Rule::new(&table, INPUT)
        .family(Family::Inet)
        .match_saddr(address, prefix);
    let guest = Rule::new(&table, GUEST).family(Family::Inet);
    let dns = guest.clone().match_daddr(network.resolver, prefix);
    let input = Chain::new(table.as_str(), INPUT)?
        .family(Family::Inet)
        .base(BaseChain::filter(FilterHook::Input, Priority::Filter));
    let policy = Chain::new(table.as_str(), GUEST)?.family(Family::Inet);
    let guest_chain = ChainName::try_from(GUEST)?;
    let host_access = host_access_host_iface_name(network.network_id);

    let connection = Connection::<Nftables>::new()?;
    let mut transaction = connection
        .transaction()
        .destroy_table(&table, Family::Inet)
        .add_table(&table, Family::Inet)
        .add_chain(input)
        .add_chain(policy)
        .add_rule(
            from_guest
                .clone()
                .match_iif(&host_access)
                .jump(guest_chain.clone()),
        )
        .add_rule(from_guest.match_iif(request.bridge_name).jump(guest_chain))
        .add_rule(
            guest
                .clone()
                .match_ct_state(CtState::ESTABLISHED)
                .match_ct_direction(CtDirection::Reply)
                .accept(),
        )
        .add_rule(dns.clone().match_udp_dport(53).accept())
        .add_rule(dns.match_tcp_dport(53).accept());

    if address.is_ipv6() {
        // The TAP guard has already checked the address and MAC in each ND message.
        transaction = transaction
            .add_rule(guest.clone().match_icmpv6_type(135).accept())
            .add_rule(guest.clone().match_icmpv6_type(136).accept());
    }

    let transaction = routed_rules(
        transaction.add_rule(guest.drop()),
        &table,
        address,
        &host_access,
        target,
    )?;
    transaction
        .commit(&connection)
        .await
        .context("install TAP host firewall")
}

/// Rejects routed traffic by default and admits only the selected uplink and
/// destination CIDRs when the operator configured egress for this network.
fn routed_rules(
    transaction: Transaction,
    table: &str,
    address: IpAddr,
    host_access: &str,
    target: &RuntimeTapTarget,
) -> Result<Transaction> {
    let ipv4 = address.is_ipv4();
    let prefix = if ipv4 { 32 } else { 128 };
    let forward = Chain::new(table, FORWARD)?
        .family(Family::Inet)
        .base(BaseChain::filter(FilterHook::Forward, Priority::Filter));
    let mut transaction = transaction.add_chain(forward);
    let forward = Rule::new(table, FORWARD).family(Family::Inet);

    // Only the host-access veth is an L3 gateway. Bridged workload traffic
    // follows the existing dataplane even if bridge netfilter is enabled.
    let from_guest = forward
        .clone()
        .match_iif(host_access)
        .match_saddr(address, prefix);
    let to_guest = forward.match_oif(host_access).match_daddr(address, prefix);

    let Some(policy) = &target.egress else {
        return Ok(transaction
            .add_rule(from_guest.drop())
            .add_rule(to_guest.drop()));
    };

    let forwarding = if ipv4 {
        "/proc/sys/net/ipv4/ip_forward"
    } else {
        "/proc/sys/net/ipv6/conf/all/forwarding"
    };
    ensure!(
        std::fs::read_to_string(forwarding)?.trim() == "1",
        "microVM egress requires host IP forwarding"
    );
    ensure!(
        !crate::network::naming::is_managed_overlay_link_name(&policy.uplink)
            && std::path::Path::new("/sys/class/net")
                .join(&policy.uplink)
                .exists(),
        "microVM egress uplink must be an existing host interface outside the overlay"
    );

    let (metadata, metadata_prefix) = metadata_address(ipv4);
    transaction = transaction.add_rule(
        from_guest
            .clone()
            .match_daddr(metadata, metadata_prefix)
            .drop(),
    );

    for cidr in &policy.destinations {
        let destination = crate::network::allocator::parse_overlay_cidr(cidr)?;
        transaction = transaction.add_rule(
            from_guest
                .clone()
                .match_oif(&policy.uplink)
                .match_daddr(destination.base_ip, destination.prefix)
                .accept(),
        );
    }

    transaction = transaction
        .add_rule(from_guest.drop())
        .add_rule(
            to_guest
                .clone()
                .match_iif(&policy.uplink)
                .match_ct_state(CtState::ESTABLISHED | CtState::RELATED)
                .match_ct_direction(CtDirection::Reply)
                .accept(),
        )
        .add_rule(to_guest.drop());

    if ipv4 {
        // Scope masquerading to this guest, its gateway, and its configured uplink.
        let nat = Chain::new(table, NAT)?
            .family(Family::Inet)
            .base(BaseChain::nat(NatHook::Postrouting, Priority::SrcNat));
        transaction = transaction.add_chain(nat).add_rule(
            Rule::new(table, NAT)
                .family(Family::Inet)
                .match_iif(host_access)
                .match_oif(&policy.uplink)
                .match_saddr(address, prefix)
                .masquerade(),
        );
    }

    Ok(transaction)
}

/// Blocks link-local IPv4 metadata and the IPv6 metadata address even on an allowed route.
fn metadata_address(ipv4: bool) -> (IpAddr, u8) {
    if ipv4 {
        (Ipv4Addr::new(169, 254, 0, 0).into(), 16)
    } else {
        (
            Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254).into(),
            128,
        )
    }
}

/// Rejects boot or adoption if the launch's host access or routing rules disappeared.
pub(super) async fn verify(attachment: Uuid, target: &RuntimeTapTarget, ipv6: bool) -> Result<()> {
    let table = table(attachment, target);
    let connection = Connection::<Nftables>::new()?;
    let rules = connection.list_rules(&table, Family::Inet).await?;

    let input_rules = if ipv6 { 8 } else { 6 };
    let forward_rules = 2;
    let egress_rules = target.egress.as_ref().map_or(0, |policy| {
        2 + policy.destinations.len() + usize::from(!ipv6)
    });
    let expected = input_rules + forward_rules + egress_rules;
    ensure!(
        rules.len() == expected,
        "TAP host firewall rules are missing"
    );

    Ok(())
}

/// Removes only the table owned by this TAP, tolerating interrupted setup.
pub(super) async fn remove(attachment: Uuid, target: &RuntimeTapTarget) -> Result<()> {
    let table = table(attachment, target);
    let connection = Connection::<Nftables>::new()?;
    connection
        .transaction()
        .destroy_table(&table, Family::Inet)
        .commit(&connection)
        .await
        .context("remove TAP host firewall")
}
