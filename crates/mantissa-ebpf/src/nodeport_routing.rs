use core::mem::{offset_of, size_of, zeroed};

use aya_ebpf::{
    bindings::{
        bpf_fib_lookup, bpf_redir_neigh, BPF_FIB_LKUP_RET_SUCCESS, BPF_FIB_LOOKUP_SKIP_NEIGH,
        TC_ACT_REDIRECT,
    },
    helpers::{bpf_fib_lookup, bpf_redirect_neigh},
    programs::TcContext,
};

use mantissa_ebpf::net::{Ipv4Header, Ipv6Header, ETH_HDR_LEN};

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;
const BPF_FIB_LOOKUP_MARK: u32 = 1 << 5;

/// The classifier counts and drops packets that it cannot route or prepare for forwarding.
pub struct ForwardingError;

/// Route the restored IPv4 reply as a packet arriving from the overlay. Linux sees the
/// public address and client tuple, which lets its routing rules select the correct path.
#[inline(never)]
pub fn redirect_ipv4(ctx: &TcContext, host_ifindex: u32) -> Result<(), ForwardingError> {
    let ip: Ipv4Header = ctx.load(ETH_HDR_LEN).map_err(|_| ForwardingError)?;
    let ports = ctx
        .load(ETH_HDR_LEN + ip.header_len())
        .map_err(|_| ForwardingError)?;
    let mut route = route_input(
        ctx,
        AF_INET,
        ip.protocol,
        ports,
        u16::from_be(ip.tot_len),
        host_ifindex,
    );
    route.__bindgen_anon_2.tos = ip.tos;
    route.__bindgen_anon_3.ipv4_src = ip.src;
    route.__bindgen_anon_4.ipv4_dst = ip.dst;

    decrement_ipv4_ttl(ctx, ETH_HDR_LEN, ip.ttl, ip.protocol)?;
    redirect_to_next_hop(ctx, &mut route)
}

/// Route the restored IPv6 reply using the public and client addresses. Keep the traffic
/// class and flow label in the lookup so Linux can apply its IPv6 routing rules.
#[inline(never)]
pub fn redirect_ipv6(ctx: &TcContext, host_ifindex: u32) -> Result<(), ForwardingError> {
    let ip: Ipv6Header = ctx.load(ETH_HDR_LEN).map_err(|_| ForwardingError)?;
    let ports = ctx
        .load(ETH_HDR_LEN + size_of::<Ipv6Header>())
        .map_err(|_| ForwardingError)?;
    let length = u16::from_be(ip.payload_len).saturating_add(size_of::<Ipv6Header>() as u16);
    let mut route = route_input(ctx, AF_INET6, ip.next_header, ports, length, host_ifindex);
    route.__bindgen_anon_2.flowinfo = ip.version_tc_flow & 0x0fff_ffffu32.to_be();
    route.__bindgen_anon_3.ipv6_src = ipv6_route_address(ip.src);
    route.__bindgen_anon_4.ipv6_dst = ipv6_route_address(ip.dst);

    decrement_ipv6_hop_limit(ctx, ETH_HDR_LEN, ip.hop_limit)?;
    redirect_to_next_hop(ctx, &mut route)
}

/// Build an ingress lookup so Linux considers the host-access interface and its forwarding
/// settings. Let the kernel check the skb directly when it carries several GSO segments.
#[inline(always)]
fn route_input(
    ctx: &TcContext,
    family: u8,
    protocol: u8,
    ports: [u16; 2],
    length: u16,
    host_ifindex: u32,
) -> bpf_fib_lookup {
    let mut route: bpf_fib_lookup = unsafe { zeroed() };
    let skb = ctx.skb.skb;
    route.family = family;
    route.l4_protocol = protocol;
    [route.sport, route.dport] = ports;
    route.ifindex = host_ifindex;
    if unsafe { (*skb).gso_size } == 0 {
        route.__bindgen_anon_1.tot_len = length;
    }

    route
}

/// Look up the route on every reply so an existing flow follows route changes. Pass the
/// selected next hop to the neighbor helper, which can resolve it even on a cold cache.
#[inline(always)]
fn redirect_to_next_hop(
    ctx: &TcContext,
    route: &mut bpf_fib_lookup,
) -> Result<(), ForwardingError> {
    let mut flags = BPF_FIB_LOOKUP_SKIP_NEIGH;
    let mark = unsafe { (*ctx.skb.skb).mark };
    if mark != 0 {
        // The Aya bindings expose the output MAC field. Linux uses its first four bytes
        // for the input mark when BPF_FIB_LOOKUP_MARK is set.
        route.smac[..size_of::<u32>()].copy_from_slice(&mark.to_ne_bytes());
        flags |= BPF_FIB_LOOKUP_MARK;
    }

    let result = unsafe {
        bpf_fib_lookup(
            ctx.skb.skb.cast(),
            route,
            size_of::<bpf_fib_lookup>() as i32,
            flags,
        )
    };
    if result != BPF_FIB_LKUP_RET_SUCCESS as i64 {
        return Err(ForwardingError);
    }

    let mut neighbor = bpf_redir_neigh {
        nh_family: u32::from(route.family),
        __bindgen_anon_1: aya_ebpf::bindings::bpf_redir_neigh__bindgen_ty_1 {
            ipv6_nh: unsafe { route.__bindgen_anon_4.ipv6_dst },
        },
    };
    let action = unsafe {
        bpf_redirect_neigh(
            route.ifindex,
            &mut neighbor,
            size_of::<bpf_redir_neigh>() as i32,
            0,
        )
    };
    if action != TC_ACT_REDIRECT as i64 {
        return Err(ForwardingError);
    }

    Ok(())
}

/// Keep IPv6 addresses in wire order when passing them to the kernel's route lookup.
#[inline(always)]
fn ipv6_route_address(address: [u8; 16]) -> [u32; 4] {
    unsafe { core::mem::transmute(address) }
}

/// Account for the routed IPv4 hop that the stack would have handled. The checksum helper
/// needs the full two-byte word containing TTL and protocol even though only TTL changes.
#[inline(always)]
pub fn decrement_ipv4_ttl(
    ctx: &TcContext,
    ip_offset: usize,
    ttl: u8,
    protocol: u8,
) -> Result<(), ForwardingError> {
    if ttl <= 1 {
        return Err(ForwardingError);
    }

    let next = ttl - 1;
    let old_word = u16::from_ne_bytes([ttl, protocol]);
    let new_word = u16::from_ne_bytes([next, protocol]);
    ctx.l3_csum_replace(
        ip_offset + offset_of!(Ipv4Header, checksum),
        u64::from(old_word),
        u64::from(new_word),
        2,
    )
    .map_err(|_| ForwardingError)?;
    ctx.store(ip_offset + offset_of!(Ipv4Header, ttl), &next, 0)
        .map_err(|_| ForwardingError)
}

/// Account for the routed IPv6 hop before redirecting the packet outside the stack.
#[inline(always)]
pub fn decrement_ipv6_hop_limit(
    ctx: &TcContext,
    ip_offset: usize,
    hop_limit: u8,
) -> Result<(), ForwardingError> {
    if hop_limit <= 1 {
        return Err(ForwardingError);
    }

    ctx.store(
        ip_offset + offset_of!(Ipv6Header, hop_limit),
        &(hop_limit - 1),
        0,
    )
    .map_err(|_| ForwardingError)
}
