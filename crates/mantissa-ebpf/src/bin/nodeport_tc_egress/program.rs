use core::mem;

use crate::nodeport::{
    nodeport_flow_events as flow_events,
    nodeport_flow_keys::{ReplyPath, TranslatedPort},
    nodeport_flows::{advance_flow, reply_owner},
    nodeport_publication::{
        owns_ipv4_socket, owns_ipv6_socket, NodePortKey, NODEPORT_VIPS, NODEPORT_VIPS_V6,
    },
    nodeport_routing::{redirect_ipv4, redirect_ipv6, ForwardingError},
    nodeport_source_keys::ipv4_source_bytes,
    nodeport_source_policy::{ipv4_source_is_allowed, ipv6_source_is_allowed},
};
use aya_ebpf::{
    bindings::{
        BPF_F_INGRESS, BPF_F_NO_PREALLOC, BPF_F_PSEUDO_HDR, TC_ACT_OK, TC_ACT_REDIRECT, TC_ACT_SHOT,
    },
    helpers::{bpf_csum_diff, bpf_ktime_get_ns, bpf_redirect},
    macros::{classifier, map},
    maps::{HashMap, PerCpuArray},
    programs::TcContext,
};
use mantissa_ebpf::{
    net::{self, EthernetHeader, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader},
    stats::{self, PacketStats},
};

const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

#[map(name = "NODEPORT_TC_EGRESS_STATS")]
static mut NODEPORT_TC_EGRESS_STATS: PerCpuArray<PacketStats> = PerCpuArray::pinned(1, 0);

enum ReplyDelivery {
    Unchanged,
    Local,
    ExternalV4,
    ExternalV6,
}

#[map]
static NODEPORT_REPLY_PATHS: HashMap<u32, ReplyPath> = HashMap::pinned(256, BPF_F_NO_PREALLOC);

/// Restore replies on their way to the private namespace. The host-access
/// interface supplies the routing context for returning them to the client.
#[classifier]
pub fn nodeport_tc_egress(mut ctx: TcContext) -> i32 {
    let len = ctx.len() as usize;
    let index = unsafe { (*ctx.skb.skb).ifindex };
    let Some(path) = (unsafe { NODEPORT_REPLY_PATHS.get(index) }) else {
        return TC_ACT_OK;
    };

    let action = match handle_packet(&mut ctx, &path.private_mac) {
        Ok(ReplyDelivery::Unchanged) => {
            flow_events::record(flow_events::RETURN_BYPASS);
            return TC_ACT_OK;
        }
        Ok(ReplyDelivery::Local) => deliver_locally(&mut ctx, path),
        Ok(ReplyDelivery::ExternalV4) => {
            redirect_ipv4(&ctx, path.host_ifindex).map(|()| TC_ACT_REDIRECT)
        }
        Ok(ReplyDelivery::ExternalV6) => {
            redirect_ipv6(&ctx, path.host_ifindex).map(|()| TC_ACT_REDIRECT)
        }
        Err(()) => Err(ForwardingError),
    };

    match action {
        Ok(action) => unsafe {
            stats::record_pass(core::ptr::addr_of_mut!(NODEPORT_TC_EGRESS_STATS), len);
            action
        },
        Err(_) => unsafe {
            stats::record_drop(core::ptr::addr_of_mut!(NODEPORT_TC_EGRESS_STATS), len);
            TC_ACT_SHOT
        },
    }
}

/// Reinject a local reply as a frame addressed to the publishing host. The packet
/// currently carries the private endpoint's MAC and must be accepted at host ingress.
#[inline(never)]
fn deliver_locally(ctx: &mut TcContext, path: &ReplyPath) -> Result<i32, ForwardingError> {
    const PACKET_HOST: u32 = 0;
    ctx.store(0, &path.host_mac, 0)
        .map_err(|_| ForwardingError)?;
    ctx.change_type(PACKET_HOST).map_err(|_| ForwardingError)?;
    Ok(unsafe { bpf_redirect(path.host_ifindex, u64::from(BPF_F_INGRESS)) } as i32)
}

/// Select the family-specific reply path. Packets for other protocols continue to the host.
fn handle_packet(ctx: &mut TcContext, private_mac: &[u8; 6]) -> Result<ReplyDelivery, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    let eth_hdr: EthernetHeader = ctx.load(0).map_err(|_| ())?;

    // The bridge can flood a frame to this port while learning its destination.
    // Only frames addressed to the private endpoint can be NodePort replies.
    if eth_hdr.dst != *private_mac {
        return Ok(ReplyDelivery::Unchanged);
    }

    match eth_hdr.protocol() {
        ETH_P_IPV4 => handle_ipv4_packet(ctx, data, data_end),
        ETH_P_IPV6 => handle_ipv6_packet(ctx, data, data_end),
        _ => Ok(ReplyDelivery::Unchanged),
    }
}

/// Restore the IPv4 reply's public source and original client destination. The socket bind,
/// current source rule, and allocation must still agree before a reply can be sent.
#[inline(never)]
fn handle_ipv4_packet(
    ctx: &mut TcContext,
    data: usize,
    data_end: usize,
) -> Result<ReplyDelivery, ()> {
    let ip_offset = net::ETH_HDR_LEN;
    let ip: *mut Ipv4Header =
        unsafe { net::mut_ptr_at(data, data_end, ip_offset).map_err(|_| ())? };
    let ip_hdr = unsafe { &mut *ip };
    if ip_hdr.version() != 4 {
        return Ok(ReplyDelivery::Unchanged);
    }
    let ihl = ip_hdr.header_len();
    if ihl < 20 {
        return Err(());
    }

    let l4_offset = ip_offset + ihl;
    let proto = ip_hdr.protocol;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(ReplyDelivery::Unchanged);
    }
    let has_more_fragments = ip_hdr.has_more_fragments();
    if ip_hdr.fragment_offset() != 0 {
        return Ok(ReplyDelivery::Unchanged);
    }

    let (src_port, dst_port) = parse_ports(data, data_end, l4_offset, proto)?;
    let tcp_flags = parse_tcp_flags(data, data_end, l4_offset, proto)?;
    let now_ns = flow_now_ns();
    if has_more_fragments {
        return Err(());
    }

    let translated = TranslatedPort {
        backend_ip: ipv4_source_bytes(ip_hdr.src.to_ne_bytes()),
        source_ip: ipv4_source_bytes(ip_hdr.dst.to_ne_bytes()),
        overlay_ifindex: unsafe { (*ctx.skb.skb).ifindex },
        source_port: dst_port,
        target_port: src_port,
        protocol: proto,
        family: 4,
        padding: [0; 2],
    };
    let Some(owner) = reply_owner(&translated, now_ns) else {
        flow_events::record(flow_events::REVERSE_MISS);
        return Err(());
    };

    // The selector may have been withdrawn or reused since the flow started.
    // Only the original publication can send a reply for this assignment.
    let key = NodePortKey {
        port: owner.public_port,
        proto,
        _pad: 0,
    };
    let Some(publication) = (unsafe { NODEPORT_VIPS.get(key) }) else {
        return Err(());
    };
    if publication.publication_id != owner.client.publication_id
        || publication.overlay_ifindex != translated.overlay_ifindex
        || !owns_ipv4_socket(publication.node_ip, owner.public_port, proto)
    {
        return Err(());
    }

    let ip = owner.client.client_ip;
    let client_ip = u32::from_ne_bytes([ip[0], ip[1], ip[2], ip[3]]);
    if owner.client.origin == 0
        && !ipv4_source_is_allowed(publication.node_ip, client_ip, owner.public_port, proto)
    {
        flow_events::record(flow_events::SOURCE_POLICY_DROP);
        return Err(());
    }

    if !advance_flow(&translated, owner.issued_at_ns, now_ns, tcp_flags, true) {
        return Err(());
    }

    rewrite_destination_v4(ctx, ip_offset, l4_offset, proto, client_ip)?;
    rewrite_source_v4(ctx, ip_offset, l4_offset, proto, publication.node_ip)?;

    let checksum_offset = l4_offset + l4_checksum_offset(proto);
    rewrite_port(ctx, l4_offset, checksum_offset, src_port, owner.public_port)?;
    rewrite_port(
        ctx,
        l4_offset + 2,
        checksum_offset,
        dst_port,
        owner.client.client_port,
    )?;

    if owner.client.origin == 0 {
        Ok(ReplyDelivery::ExternalV4)
    } else {
        Ok(ReplyDelivery::Local)
    }
}

/// Restore an IPv6 reply only while the public reservation and flow still permit it.
#[inline(never)]
fn handle_ipv6_packet(
    ctx: &mut TcContext,
    data: usize,
    data_end: usize,
) -> Result<ReplyDelivery, ()> {
    let ip_offset = net::ETH_HDR_LEN;
    let ip_hdr: Ipv6Header = ctx.load(ip_offset).map_err(|_| ())?;
    if ip_hdr.version() != 6 {
        return Ok(ReplyDelivery::Unchanged);
    }

    let proto = ip_hdr.next_header;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(ReplyDelivery::Unchanged);
    }

    let l4_offset = ip_offset + mem::size_of::<Ipv6Header>();
    let (src_port, dst_port) = parse_ports(data, data_end, l4_offset, proto)?;
    let tcp_flags = parse_tcp_flags(data, data_end, l4_offset, proto)?;
    let now_ns = flow_now_ns();
    let translated = TranslatedPort {
        backend_ip: ip_hdr.src,
        source_ip: ip_hdr.dst,
        overlay_ifindex: unsafe { (*ctx.skb.skb).ifindex },
        source_port: dst_port,
        target_port: src_port,
        protocol: proto,
        family: 6,
        padding: [0; 2],
    };
    let Some(owner) = reply_owner(&translated, now_ns) else {
        flow_events::record(flow_events::REVERSE_MISS);
        return Err(());
    };

    // The selector may have been withdrawn or reused since the flow started.
    // Only the original publication can send a reply for this assignment.
    let key = NodePortKey {
        port: owner.public_port,
        proto,
        _pad: 0,
    };
    let Some(publication) = (unsafe { NODEPORT_VIPS_V6.get(key) }) else {
        return Err(());
    };
    if publication.publication_id != owner.client.publication_id
        || publication.overlay_ifindex != translated.overlay_ifindex
        || !owns_ipv6_socket(&publication.node_ip, owner.public_port, proto)
    {
        return Err(());
    }

    if owner.client.origin == 0
        && !ipv6_source_is_allowed(
            &publication.node_ip,
            &owner.client.client_ip,
            owner.public_port,
            proto,
        )
    {
        flow_events::record(flow_events::SOURCE_POLICY_DROP);
        return Err(());
    }

    if !advance_flow(&translated, owner.issued_at_ns, now_ns, tcp_flags, true) {
        return Err(());
    }

    rewrite_destination_v6(ctx, ip_offset, l4_offset, proto, &owner.client.client_ip)?;
    rewrite_source_v6(ctx, ip_offset, l4_offset, proto, &publication.node_ip)?;

    let checksum_offset = l4_offset + l4_checksum_offset(proto);
    rewrite_port(ctx, l4_offset, checksum_offset, src_port, owner.public_port)?;
    rewrite_port(
        ctx,
        l4_offset + 2,
        checksum_offset,
        dst_port,
        owner.client.client_port,
    )?;

    if owner.client.origin == 0 {
        Ok(ReplyDelivery::ExternalV6)
    } else {
        Ok(ReplyDelivery::Local)
    }
}

/// Restore a public or client transport port and update the transport checksum.
#[inline(never)]
fn rewrite_port(
    ctx: &mut TcContext,
    port_offset: usize,
    checksum_offset: usize,
    translated: u16,
    original: u16,
) -> Result<(), ()> {
    if translated != original {
        ctx.store(port_offset, &original, 0).map_err(|_| ())?;
        ctx.l4_csum_replace(checksum_offset, translated as u64, original as u64, 2)
            .map_err(|_| ())?;
    }
    Ok(())
}

/// Use the same monotonic clock as ingress and the reclaimer.
#[inline(always)]
fn flow_now_ns() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

/// Load and validate the fixed TCP header prefix at the provided transport offset.
///
/// Reverse-path NodePort matching only needs the stable header fields and flags, but malformed TCP
/// packets must pass validation before they can change connection state.
fn read_tcp_header(data: usize, data_end: usize, l4_offset: usize) -> Result<TcpHeader, ()> {
    let tcp: TcpHeader = unsafe { net::read_at(data, data_end, l4_offset).map_err(|_| ())? };
    let header_len = tcp.data_offset();
    if header_len < core::mem::size_of::<TcpHeader>() || data + l4_offset + header_len > data_end {
        return Err(());
    }
    Ok(tcp)
}

/// Parse the transport ports used to match one reverse flow key.
fn parse_ports(
    data: usize,
    data_end: usize,
    l4_offset: usize,
    proto: u8,
) -> Result<(u16, u16), ()> {
    if proto == IPPROTO_TCP {
        let tcp = read_tcp_header(data, data_end, l4_offset)?;
        return Ok((tcp.source, tcp.dest));
    }
    if proto == IPPROTO_UDP {
        let udp: UdpHeader = unsafe { net::read_at(data, data_end, l4_offset).map_err(|_| ())? };
        return Ok((udp.source, udp.dest));
    }
    Err(())
}

/// Return the TCP flags byte for the current packet, or zero for UDP packets.
///
/// UDP does not carry handshake flags, so the reverse-path state machine treats a zero flag byte
/// as "not applicable" for that protocol.
fn parse_tcp_flags(data: usize, data_end: usize, l4_offset: usize, proto: u8) -> Result<u8, ()> {
    if proto == IPPROTO_TCP {
        return Ok(read_tcp_header(data, data_end, l4_offset)?.flags());
    }
    Ok(0)
}

/// Return the checksum field offset within the TCP or UDP header.
#[inline(always)]
fn l4_checksum_offset(proto: u8) -> usize {
    if proto == IPPROTO_TCP {
        16
    } else {
        6
    }
}

/// Rewrite the destination IPv4 address back to the external client after NodePort SNAT.
#[inline(never)]
fn rewrite_destination_v4(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    client_ip: u32,
) -> Result<(), ()> {
    let old_dst: u32 = ctx.load(ip_offset + 16).map_err(|_| ())?;
    if old_dst != client_ip {
        ctx.store(ip_offset + 16, &client_ip, 0).map_err(|_| ())?;
    }
    ctx.l3_csum_replace(ip_offset + 10, old_dst as u64, client_ip as u64, 4)
        .map_err(|_| ())?;
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(proto),
        old_dst as u64,
        client_ip as u64,
        (BPF_F_PSEUDO_HDR as u64) | 4,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Restore the published IPv4 address and update the checksums.
#[inline(never)]
fn rewrite_source_v4(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    public_ip: u32,
) -> Result<(), ()> {
    let old_src: u32 = ctx.load(ip_offset + 12).map_err(|_| ())?;
    if old_src != public_ip {
        ctx.store(ip_offset + 12, &public_ip, 0).map_err(|_| ())?;
    }
    ctx.l3_csum_replace(ip_offset + 10, old_src as u64, public_ip as u64, 4)
        .map_err(|_| ())?;
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(proto),
        old_src as u64,
        public_ip as u64,
        (BPF_F_PSEUDO_HDR as u64) | 4,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Rewrite the destination IPv6 address back to the external client after NodePort SNAT.
#[inline(never)]
fn rewrite_destination_v6(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    client_ip: &[u8; 16],
) -> Result<(), ()> {
    let offset = ip_offset + mem::offset_of!(Ipv6Header, dst);
    let old: [u8; 16] = ctx.load(offset).map_err(|_| ())?;
    ctx.store(offset, client_ip, 0).map_err(|_| ())?;

    let checksum_delta = ipv6_address_csum_diff(&old, client_ip)?;
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(proto),
        0,
        checksum_delta,
        BPF_F_PSEUDO_HDR as u64,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Restore the published IPv6 address and update the transport checksum.
#[inline(never)]
fn rewrite_source_v6(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    public_ip: &[u8; 16],
) -> Result<(), ()> {
    let offset = ip_offset + mem::offset_of!(Ipv6Header, src);
    let old: [u8; 16] = ctx.load(offset).map_err(|_| ())?;
    ctx.store(offset, public_ip, 0).map_err(|_| ())?;

    let checksum_delta = ipv6_address_csum_diff(&old, public_ip)?;
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(proto),
        0,
        checksum_delta,
        BPF_F_PSEUDO_HDR as u64,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Compute the checksum delta for one IPv6 pseudo-header address rewrite.
fn ipv6_address_csum_diff(old: &[u8; 16], new: &[u8; 16]) -> Result<u64, ()> {
    let diff = unsafe {
        bpf_csum_diff(
            old.as_ptr().cast_mut().cast(),
            old.len() as u32,
            new.as_ptr().cast_mut().cast(),
            new.len() as u32,
            0,
        )
    };
    if diff < 0 {
        return Err(());
    }
    Ok(diff as u64)
}
