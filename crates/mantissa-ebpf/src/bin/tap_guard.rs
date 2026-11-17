#![no_std]
#![cfg_attr(not(test), no_main)]

use core::mem::size_of;

use aya_ebpf::{bindings::xdp_action, macros::xdp, programs::XdpContext};
use mantissa_ebpf::net::{self, EthernetHeader, Icmpv6NeighborTarget, Ipv4Header, Ipv6Header};

const IPV4: u16 = 0x0800;
const ARP: u16 = 0x0806;
const IPV6: u16 = 0x86dd;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const ND_ROUTER_FLAG: u32 = 1 << 31;

#[repr(C)]
struct Policy {
    mac: [u8; 6],
    family: u8,
    egress: u8,
    gateway_mac: [u8; 6],
    address: [u8; 16],
    mask: [u8; 16],
    link_local: [u8; 16],
}

// The host patches the policy before loading the program. Volatile reads keep
// LLVM from substituting the default values into the packet checks.
#[unsafe(no_mangle)]
static TAP_POLICY: Policy = Policy {
    mac: [0; 6],
    family: 0,
    egress: 0,
    gateway_mac: [0; 6],
    address: [0; 16],
    mask: [0; 16],
    link_local: [0; 16],
};

#[repr(C)]
#[derive(Clone, Copy)]
struct Arp {
    hardware: u16,
    protocol: u16,
    hardware_size: u8,
    protocol_size: u8,
    operation: u16,
    sender_mac: [u8; 6],
    sender_ip: [u8; 4],
    target_mac: [u8; 6],
    target_ip: [u8; 4],
}

/// Checks frames from the guest before the bridge classifiers can learn or
/// translate any of their addresses.
#[xdp]
pub fn tap_guard(ctx: XdpContext) -> u32 {
    let data = ctx.data();
    let end = ctx.data_end();

    if allowed(data, end).is_ok() {
        xdp_action::XDP_PASS
    } else {
        xdp_action::XDP_DROP
    }
}

/// Confines a guest to its assigned Ethernet and IP identities.
#[inline(always)]
fn allowed(data: usize, end: usize) -> Result<(), ()> {
    let eth: EthernetHeader = unsafe { net::read_at(data, end, 0).map_err(|_| ())? };
    let policy = unsafe { core::ptr::read_volatile(&TAP_POLICY) };

    if eth.source() != policy.mac {
        return Err(());
    }

    let offset = size_of::<EthernetHeader>();
    let routed = policy.egress != 0 && eth.dst == policy.gateway_mac;

    match (policy.family, eth.protocol()) {
        (4, IPV4) => ipv4(data, end, offset, &policy, routed),
        (4, ARP) => arp(data, end, offset, &policy),
        (6, IPV6) => ipv6(data, end, offset, &policy, routed),
        _ => Err(()),
    }
}

/// Keeps IPv4 traffic on the assigned overlay and rejects borrowed source addresses.
#[inline(always)]
fn ipv4(data: usize, end: usize, offset: usize, policy: &Policy, routed: bool) -> Result<(), ()> {
    let ip: Ipv4Header = unsafe { net::read_at(data, end, offset).map_err(|_| ())? };
    let source = ip.src.to_ne_bytes();
    let destination = ip.dst.to_ne_bytes();

    if ip.version() != 4
        || ip.header_len() != size_of::<Ipv4Header>()
        || source != policy.address[..4]
        || (!routed && !in_subnet(&destination, policy))
    {
        return Err(());
    }

    Ok(())
}

/// Accepts ARP only when the sender IP and MAC match the reserved attachment.
#[inline(always)]
fn arp(data: usize, end: usize, offset: usize, policy: &Policy) -> Result<(), ()> {
    let arp: Arp = unsafe { net::read_at(data, end, offset).map_err(|_| ())? };

    if u16::from_be(arp.hardware) == 1
        && u16::from_be(arp.protocol) == IPV4
        && arp.hardware_size == 6
        && arp.protocol_size == 4
        && matches!(u16::from_be(arp.operation), 1 | 2)
        && arp.sender_mac == policy.mac
        && arp.sender_ip == policy.address[..4]
        && in_subnet(&arp.target_ip, policy)
    {
        Ok(())
    } else {
        Err(())
    }
}

/// Separates IPv6 neighbor discovery from data traffic so an advertisement
/// cannot claim another endpoint's address.
#[inline(always)]
fn ipv6(data: usize, end: usize, offset: usize, policy: &Policy, routed: bool) -> Result<(), ()> {
    let ip: Ipv6Header = unsafe { net::read_at(data, end, offset).map_err(|_| ())? };
    let transport = offset + size_of::<Ipv6Header>();

    if ip.version() != 6 {
        return Err(());
    }

    if ip.next_header == ICMPV6 {
        let kind: u8 = unsafe { net::read_at(data, end, transport).map_err(|_| ())? };

        match kind {
            135 | 136 => return neighbor(data, end, transport, &ip, policy),
            1..=4 | 128 | 129 => {}
            _ => return Err(()),
        }
    } else if !matches!(ip.next_header, TCP | UDP) {
        return Err(());
    }

    if ip.src != policy.address || (!routed && !in_subnet(&ip.dst, policy)) {
        return Err(());
    }

    Ok(())
}

/// Checks the entire supported ND option list. Additional options are rejected
/// so they cannot carry a second, conflicting link-layer address.
#[inline(always)]
fn neighbor(
    data: usize,
    end: usize,
    offset: usize,
    ip: &Ipv6Header,
    policy: &Policy,
) -> Result<(), ()> {
    let message: Icmpv6NeighborTarget = unsafe { net::read_at(data, end, offset).map_err(|_| ())? };
    let length = u16::from_be(ip.payload_len) as usize;

    if ip.hop_limit != 255 || message.code != 0 {
        return Err(());
    }

    let solicitation = message.icmp_type == 135;
    let target_is_owned = message.target == policy.address || message.target == policy.link_local;

    if solicitation && ip.src == [0; 16] {
        return if target_is_owned && length == size_of::<Icmpv6NeighborTarget>() {
            Ok(())
        } else {
            Err(())
        };
    }

    if ip.src != policy.address && ip.src != policy.link_local {
        return Err(());
    }

    if solicitation {
        if !in_subnet(&message.target, policy) {
            return Err(());
        }
    } else if !target_is_owned || u32::from_be(message.flags_or_reserved) & ND_ROUTER_FLAG != 0 {
        return Err(());
    }

    let header = size_of::<Icmpv6NeighborTarget>();

    // A unicast advertisement can omit the link-layer option during reachability checks.
    if length == header {
        return Ok(());
    }

    if length != header + 8 {
        return Err(());
    }

    let option: [u8; 8] = unsafe { net::read_at(data, end, offset + header).map_err(|_| ())? };
    let expected_type = if solicitation { 1 } else { 2 };

    if option[0] == expected_type && option[1] == 1 && option[2..] == policy.mac {
        Ok(())
    } else {
        Err(())
    }
}

/// Uses the configured prefix without depending on host byte order.
#[inline(always)]
fn in_subnet<const N: usize>(address: &[u8; N], policy: &Policy) -> bool {
    for index in 0..N {
        let mask = policy.mask[index];

        if (address[index] ^ policy.address[index]) & mask != 0 {
            return false;
        }
    }

    true
}

#[cfg(test)]
/// Supplies an entry point for host builds of this BPF binary.
fn main() {}

#[cfg(not(test))]
#[panic_handler]
/// Satisfies the freestanding BPF target, which cannot unwind.
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
