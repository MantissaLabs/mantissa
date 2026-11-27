use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anyhow::{Context, Result, ensure};
use futures::TryStreamExt;
use nlink::netlink::nftables::{
    BaseChain, Chain, ChainName, CtDirection, CtState, Family, FilterHook, NatHook, Priority, Rule,
    Transaction,
    expr::RuleExpr,
    types::{CmpOp, MetaKey, PayloadBase},
};
use nlink::netlink::{Connection, Nftables};
use rtnetlink::Handle;
use rtnetlink::packet_route::link::LinkAttribute;
use tokio::sync::Mutex;
use uuid::Uuid;

use crate::network::naming::host_access_host_iface_name;

use super::{AttachmentProvisioningRequest, RuntimeTapTarget};

const INPUT: &str = "input";
const GUEST: &str = "guest";
const FORWARD: &str = "forward";
const NAT: &str = "postrouting";

const TABLE_PREFIX: &str = "mantissa_tap_";

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct FirewallOwner {
    attachment: Uuid,
    launch: Uuid,
}

impl FirewallOwner {
    /// Names the table after this launch so cleanup cannot remove a replacement's policy.
    fn table(self) -> String {
        format!(
            "{TABLE_PREFIX}{}_{}",
            self.attachment.simple(),
            self.launch.simple()
        )
    }

    /// Recognizes only the exact names Mantissa generates for guest firewall tables.
    fn from_table(name: &str) -> Option<Self> {
        let (attachment, launch) = name.strip_prefix(TABLE_PREFIX)?.split_once('_')?;
        let owner = Self {
            attachment: Uuid::parse_str(attachment).ok()?,
            launch: Uuid::parse_str(launch).ok()?,
        };

        (owner.table() == name).then_some(owner)
    }

    /// Correlates the firewall with the full kernel link owner, even if link names collide.
    fn alias(self) -> String {
        super::owner_alias(self.attachment, self.launch)
    }

    /// Verify that the old launch has no TAP before replacing its firewall rules.
    async fn has_tap(self, handle: &Handle) -> Result<bool> {
        Ok(tap_aliases(handle).await?.contains(&self.alias()))
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct GuestAddress {
    host_access: String,
    address: IpAddr,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CleanupState {
    Owned,
    Reclaimable,
}

/// Indexes local firewall tables by guest address so TAP starts only inspect conflicting owners.
#[derive(Debug, Default)]
pub(crate) struct TapFirewallInventory {
    guests: Mutex<HashMap<GuestAddress, HashMap<FirewallOwner, CleanupState>>>,
}

impl TapFirewallInventory {
    /// Retire leftover tables before the backend accepts launches, while retaining tables
    /// for any recovered launch or TAP whose complete ownership is still visible.
    pub(crate) async fn restore(&self, recovered: &HashSet<(Uuid, Uuid)>) -> Result<()> {
        if !crate::config::kernel_network_provisioning_enabled() {
            return Ok(());
        }

        let connection = Connection::<Nftables>::new()?;
        let tables = connection.list_tables_in(Family::Inet).await?;
        let owners = tables
            .iter()
            .filter_map(|table| FirewallOwner::from_table(&table.name));
        let mut owners = owners.peekable();
        if owners.peek().is_none() {
            return Ok(());
        }

        // A launch installs the table after naming its TAP. Read links after reading tables
        // so the sweep can see the owner of every table it considers.
        let (route, handle, _) = rtnetlink::new_connection()?;
        let _route = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(route));
        let taps = tap_aliases(&handle).await?;

        let mut guests = self.guests.lock().await;
        for owner in owners {
            let table = owner.table();
            let launch_recovered = recovered.contains(&(owner.attachment, owner.launch));
            if !launch_recovered && !taps.contains(&owner.alias()) {
                destroy_table(&connection, &table).await?;
                continue;
            }

            let rules = connection.list_rules(&table, Family::Inet).await?;
            let guest = rules
                .iter()
                .filter(|rule| rule.chain == INPUT)
                .find_map(|rule| guest_address(&rule.expressions()))
                .with_context(|| format!("read guest address from firewall table {table}"))?;
            let state = if launch_recovered {
                CleanupState::Owned
            } else {
                CleanupState::Reclaimable
            };
            guests
                .entry(guest)
                .or_default()
                .entry(owner)
                .or_insert(state);
        }

        Ok(())
    }
}

/// Look for full ownership aliases even on TAP devices renamed outside Mantissa.
pub(super) async fn tap_aliases(handle: &Handle) -> Result<HashSet<String>> {
    let mut aliases = HashSet::new();
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await? {
        for attribute in link.attributes {
            if let LinkAttribute::IfAlias(alias) = attribute {
                aliases.insert(alias);
            }
        }
    }

    Ok(aliases)
}

/// Read the source address and host-access interface from a saved guest input rule.
fn guest_address(expressions: &[RuleExpr]) -> Option<GuestAddress> {
    let mut host_access = None;
    let mut address = None;
    for pair in expressions.windows(2) {
        let [
            load,
            RuleExpr::Cmp {
                op: CmpOp::Eq,
                data,
                ..
            },
        ] = pair
        else {
            continue;
        };

        match load {
            RuleExpr::Meta {
                key: MetaKey::IifName,
                ..
            } => {
                let interface = std::str::from_utf8(data).ok()?.trim_end_matches('\0');
                if interface.starts_with("mnhost-") {
                    host_access = Some(interface.to_owned());
                }
            }
            RuleExpr::Payload {
                base: PayloadBase::Network,
                offset: 12,
                len: 4,
                ..
            } => {
                address = <[u8; 4]>::try_from(data.as_slice()).ok().map(IpAddr::from);
            }
            RuleExpr::Payload {
                base: PayloadBase::Network,
                offset: 8,
                len: 16,
                ..
            } => {
                address = <[u8; 16]>::try_from(data.as_slice()).ok().map(IpAddr::from);
            }
            _ => {}
        }
    }

    Some(GuestAddress {
        host_access: host_access?,
        address: address?,
    })
}

/// Limits guest access to host sockets. Replies to connections the host opened
/// remain valid, including probes from the same address as the DNS resolver.
pub(super) async fn ensure(
    handle: &Handle,
    request: &AttachmentProvisioningRequest<'_>,
    target: &RuntimeTapTarget,
) -> Result<()> {
    let network = request.network;
    let owner = FirewallOwner {
        attachment: network.attachment_id,
        launch: target.launch_id,
    };
    let table = owner.table();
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

    let mut transaction = routed_rules(
        transaction.add_rule(guest.drop()),
        &table,
        address,
        &host_access,
        target,
    )?;
    let guest_address = GuestAddress {
        host_access: host_access.clone(),
        address,
    };
    let mut guests = target.firewalls.guests.lock().await;
    let owners = guests.entry(guest_address).or_default();
    for (&existing, &state) in owners.iter() {
        if existing == owner {
            continue;
        }
        ensure!(
            state == CleanupState::Reclaimable,
            "guest address {address} still belongs to firewall table {}",
            existing.table()
        );
        ensure!(
            !existing.has_tap(handle).await?,
            "guest address {address} still has a TAP for firewall table {}",
            existing.table()
        );
        transaction = transaction.destroy_table(&existing.table(), Family::Inet);
    }

    // Keep ownership if the transaction result is uncertain. Teardown will retry by launch ID.
    owners.insert(owner, CleanupState::Owned);
    transaction
        .commit(&connection)
        .await
        .context("install TAP host firewall")?;
    owners.retain(|existing, _| *existing == owner);

    Ok(())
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
    let table = FirewallOwner {
        attachment,
        launch: target.launch_id,
    }
    .table();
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

/// Releases the ended launch's rules and remembers a failed cleanup until it can be retried.
pub(super) async fn remove(
    network: &crate::runtime::types::RuntimeNetworkConfig,
    target: &RuntimeTapTarget,
) -> Result<()> {
    let owner = FirewallOwner {
        attachment: network.attachment_id,
        launch: target.launch_id,
    };
    let guest_address = GuestAddress {
        host_access: host_access_host_iface_name(network.network_id),
        address: network.address,
    };
    let mut guests = target.firewalls.guests.lock().await;
    let owners = guests.entry(guest_address.clone()).or_default();
    owners.insert(owner, CleanupState::Reclaimable);

    let connection = Connection::<Nftables>::new()?;
    destroy_table(&connection, &owner.table()).await?;
    owners.remove(&owner);
    if owners.is_empty() {
        guests.remove(&guest_address);
    }

    Ok(())
}

/// Delete only the named guest table and accept an already completed cleanup.
async fn destroy_table(connection: &Connection<Nftables>, table: &str) -> Result<()> {
    connection
        .transaction()
        .destroy_table(table, Family::Inet)
        .commit(connection)
        .await
        .with_context(|| format!("remove TAP firewall table {table}"))
}
