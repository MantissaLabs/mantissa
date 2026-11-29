#![no_std]
#![allow(static_mut_refs)]
#![cfg_attr(not(test), no_main)]

use core::mem;

use aya_ebpf::{
    bindings::bpf_adj_room_mode::BPF_ADJ_ROOM_MAC,
    bindings::{
        BPF_F_ADJ_ROOM_ENCAP_L2_ETH, BPF_F_ADJ_ROOM_NO_CSUM_RESET, BPF_F_NO_PREALLOC,
        BPF_F_PSEUDO_HDR, TC_ACT_SHOT, TC_ACT_UNSPEC,
    },
    helpers::{bpf_csum_diff, bpf_ktime_get_ns},
    macros::{classifier, map},
    maps::{HashMap, LruHashMap, PerCpuArray},
    programs::TcContext,
};
use mantissa_ebpf::{
    lb::{ConntrackMetadata, ConntrackVerdict, Flow4, Flow6, NodePortNat, NodePortNat6},
    net::{self, EthernetHeader, Ipv4Header, Ipv6Header, TcpHeader, UdpHeader},
    nodeport_flow_events as flow_events,
    nodeport_flow_keys::{ClientFlow, ReclaimRequest, TranslatedPort},
    nodeport_flows::{allocate, reclaim_port, retire_flow},
    nodeport_publication::{
        owns_ipv4_socket, owns_ipv6_socket, NodePortEntry, NodePortEntry6, NodePortKey,
        NODEPORT_VIPS, NODEPORT_VIPS_V6,
    },
    nodeport_routing::{decrement_ipv4_ttl, decrement_ipv6_hop_limit},
    nodeport_source_keys::ipv4_source_bytes,
    nodeport_source_policy::{ipv4_source_is_allowed, ipv6_source_is_allowed},
    stats::{self, PacketStats},
};

const ETH_P_IPV4: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const LOOPBACK_HDR_LEN: usize = 4;
const NODEPORT_INGRESS_DROP_REASON_COUNT: u32 = 6;
const SPARSE_MAP_FLAGS: u32 = BPF_F_NO_PREALLOC;

#[repr(u32)]
#[derive(Clone, Copy)]
enum IngressDropReason {
    InvalidIpv4Header = 0,
    InvalidL4Header = 1,
    MissingHostEntry = 2,
    NatInsertFailure = 3,
    RewriteFailure = 4,
    FragmentedIpv4Packets = 5,
}

#[derive(Clone, Copy)]
enum IngressOutcome {
    Ignored,
    Redirected,
    Denied,
}

// The loader supplies the loopback index from the network namespace that owns these hooks.
#[no_mangle]
static NODEPORT_LOOPBACK_IFINDEX: u32 = 0;

#[repr(C)]
#[derive(Clone, Copy)]
struct NodePortHost {
    mac: [u8; 6],
    tcp_mss: u16,
    host_ip: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NodePortHost6 {
    mac: [u8; 6],
    tcp_mss: u16,
    host_ip: [u8; 16],
}

#[map(name = "NODEPORT_TC_INGRESS_STATS")]
static mut NODEPORT_TC_INGRESS_STATS: PerCpuArray<PacketStats> = PerCpuArray::pinned(1, 0);

#[map(name = "NODEPORT_TC_INGRESS_DROP_REASONS")]
static mut NODEPORT_TC_INGRESS_DROP_REASONS: PerCpuArray<u64> =
    PerCpuArray::pinned(NODEPORT_INGRESS_DROP_REASON_COUNT, 0);

#[map(name = "NODEPORT_TC_FLOW_EVENTS")]
static mut NODEPORT_TC_FLOW_EVENTS: PerCpuArray<u64> = PerCpuArray::pinned(flow_events::COUNT, 0);

#[map(name = "NODEPORT_FWD")]
static mut NODEPORT_FWD: LruHashMap<Flow4, NodePortNat> = LruHashMap::pinned(2048, 0);

#[map(name = "NODEPORT_FWD_V6")]
static mut NODEPORT_FWD_V6: LruHashMap<Flow6, NodePortNat6> = LruHashMap::pinned(2048, 0);

#[map(name = "NODEPORT_REV")]
static mut NODEPORT_REV: LruHashMap<Flow4, NodePortNat> = LruHashMap::pinned(2048, 0);

#[map(name = "NODEPORT_REV_V6")]
static mut NODEPORT_REV_V6: LruHashMap<Flow6, NodePortNat6> = LruHashMap::pinned(2048, 0);

#[map(name = "NODEPORT_HOST")]
static mut NODEPORT_HOST: HashMap<u32, NodePortHost> = HashMap::pinned(256, SPARSE_MAP_FLAGS);

#[map(name = "NODEPORT_HOST_V6")]
static mut NODEPORT_HOST_V6: HashMap<u32, NodePortHost6> = HashMap::pinned(256, SPARSE_MAP_FLAGS);

/// Intercept external nodeport traffic and redirect it into the overlay dataplane.
#[classifier]
pub fn nodeport_tc_ingress(mut ctx: TcContext) -> i32 {
    // GRO can present large skbs on the physical ingress path, so we classify first instead of
    // dropping by skb length before we know whether the packet is a published NodePort flow.
    let len = ctx.len() as usize;

    match handle_packet(&mut ctx) {
        Ok(IngressOutcome::Ignored) => TC_ACT_UNSPEC,
        Ok(IngressOutcome::Redirected) => unsafe {
            stats::record_pass(core::ptr::addr_of_mut!(NODEPORT_TC_INGRESS_STATS), len);
            TC_ACT_SHOT
        },
        Ok(IngressOutcome::Denied) => unsafe {
            stats::record_drop(core::ptr::addr_of_mut!(NODEPORT_TC_INGRESS_STATS), len);
            TC_ACT_SHOT
        },
        Err(reason) => unsafe {
            stats::record_drop(core::ptr::addr_of_mut!(NODEPORT_TC_INGRESS_STATS), len);
            stats::increment_reason(
                core::ptr::addr_of_mut!(NODEPORT_TC_INGRESS_DROP_REASONS),
                reason as u32,
            );
            TC_ACT_SHOT
        },
    }
}

/// Trust the ingress interface so an external packet cannot claim host-local access by address.
#[inline(always)]
fn is_host_local(ctx: &TcContext) -> bool {
    let loopback = unsafe { (&raw const NODEPORT_LOOPBACK_IFINDEX).read_volatile() };
    loopback != 0 && unsafe { (*ctx.skb.skb).ifindex } == loopback
}

/// Parse a packet, rewrite it to a service VIP, and redirect it into the host-access bridge port.
fn handle_packet(ctx: &mut TcContext) -> Result<IngressOutcome, IngressDropReason> {
    let data = ctx.data();
    let data_end = ctx.data_end();
    let Some((eth_proto, ip_offset)) =
        locate_l3_offset(ctx, data, data_end).map_err(|_| IngressDropReason::InvalidIpv4Header)?
    else {
        return Ok(IngressOutcome::Ignored);
    };

    match eth_proto {
        ETH_P_IPV4 => handle_ipv4_packet(ctx, data, data_end, ip_offset),
        ETH_P_IPV6 => handle_ipv6_packet(ctx, data, data_end, ip_offset),
        _ => Ok(IngressOutcome::Ignored),
    }
}

/// Admit an IPv4 request under the current source rule, then assign a source port before
/// translating it into the overlay. The reply hook uses the assignment to find the client.
fn handle_ipv4_packet(
    ctx: &mut TcContext,
    data: usize,
    data_end: usize,
    ip_offset: usize,
) -> Result<IngressOutcome, IngressDropReason> {
    let ip: *mut Ipv4Header = unsafe {
        net::mut_ptr_at(data, data_end, ip_offset)
            .map_err(|_| IngressDropReason::InvalidIpv4Header)?
    };
    let ip_hdr = unsafe { &mut *ip };
    if ip_hdr.version() != 4 {
        return Ok(IngressOutcome::Ignored);
    }
    let ihl = ip_hdr.header_len();
    if ihl < 20 {
        return Err(IngressDropReason::InvalidIpv4Header);
    }

    let l4_offset = ip_offset + ihl;
    let proto = ip_hdr.protocol;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(IngressOutcome::Ignored);
    }
    let has_more_fragments = ip_hdr.has_more_fragments();
    if ip_hdr.fragment_offset() != 0 {
        return Ok(IngressOutcome::Ignored);
    }

    let (src_port, dst_port, tcp_flags) = parse_transport(data, data_end, l4_offset, proto)
        .map_err(|_| IngressDropReason::InvalidL4Header)?;
    let now_ns = flow_now_ns();
    let key = NodePortKey {
        port: dst_port,
        proto,
        _pad: 0,
    };

    let Some(entry) = (unsafe { NODEPORT_VIPS.get(key) }) else {
        return Ok(IngressOutcome::Ignored);
    };
    if entry.node_ip != ip_hdr.dst || entry.overlay_ifindex == 0 {
        return Ok(IngressOutcome::Ignored);
    }
    if !owns_ipv4_socket(entry.node_ip, dst_port, proto) {
        return Ok(IngressOutcome::Ignored);
    }
    if has_more_fragments {
        return Err(IngressDropReason::FragmentedIpv4Packets);
    }

    // Read the original source before an MSS rewrite can invalidate packet header pointers.
    let original_src = ip_hdr.src;
    let ttl = ip_hdr.ttl;
    let host_local = u8::from(is_host_local(ctx));
    if host_local == 0 && !ipv4_source_is_allowed(entry.node_ip, original_src, dst_port, proto) {
        record_flow_event(flow_events::SOURCE_POLICY_DROP);
        return Ok(IngressOutcome::Denied);
    }

    // An external request needs one hop to reach the overlay. Drop an expired packet before
    // allocating a port, since a backend will never receive it.
    if host_local == 0 && ttl <= 1 {
        return Ok(IngressOutcome::Denied);
    }

    let host = unsafe {
        NODEPORT_HOST
            .get(entry.overlay_ifindex)
            .ok_or(IngressDropReason::MissingHostEntry)?
    };
    let client = ClientFlow {
        client_ip: ipv4_source_bytes(original_src.to_ne_bytes()),
        publication_id: entry.publication_id,
        client_port: src_port,
        origin: host_local,
        padding: [0; 5],
    };
    let mut translated = TranslatedPort {
        overlay_ifindex: entry.overlay_ifindex,
        source_port: 0,
        target_port: entry.vip_port,
        protocol: proto,
        family: 4,
        padding: [0; 2],
    };
    let allow_new = ConntrackMetadata::begin_flow(proto, tcp_flags, now_ns).is_some();
    let allocation = allocate(
        &client,
        &mut translated,
        &ipv4_source_bytes(entry.vip.to_ne_bytes()),
        now_ns,
        allow_new,
    );
    if allocation == 0 {
        if !allow_new {
            return Ok(IngressOutcome::Ignored);
        }
        return Err(IngressDropReason::NatInsertFailure);
    }

    let request = ForwardV4 {
        allocation,
        translated,
        original_src,
        src_port,
        dst_port,
        host_local,
        ttl,
        tcp_flags,
        l4_offset,
    };
    let Some(close_after_forward) = record_v4_flow(entry, host, &request)? else {
        return Ok(IngressOutcome::Ignored);
    };
    forward_v4(ctx, ip_offset, entry, host, &request)?;
    if close_after_forward {
        close_v4_flow(entry, host, &request);
    }

    Ok(IngressOutcome::Redirected)
}

/// Carries the parsed packet and assigned port between flow recording and rewriting. Keeping
/// these steps in separate BPF functions limits stack use and avoids relying on packet pointers
/// after a rewrite.
struct ForwardV4 {
    allocation: u64,
    translated: TranslatedPort,
    original_src: u32,
    src_port: u16,
    dst_port: u16,
    host_local: u8,
    ttl: u8,
    tcp_flags: u8,
    l4_offset: usize,
}

/// Update connection tracking for the assigned IPv4 port. Write both cache entries before
/// forwarding since a backend can reply as soon as the request reaches the overlay.
#[inline(never)]
fn record_v4_flow(
    entry: &NodePortEntry,
    host: &NodePortHost,
    request: &ForwardV4,
) -> Result<Option<bool>, IngressDropReason> {
    let ForwardV4 {
        allocation,
        translated,
        original_src,
        src_port,
        dst_port,
        host_local,
        tcp_flags,
        ..
    } = *request;
    let now_ns = flow_now_ns();
    let proto = translated.protocol;
    let initial_state = ConntrackMetadata::begin_flow(proto, tcp_flags, now_ns);
    let client_flow = forward_key_v4(entry, host, request);
    let reverse_flow = reverse_key_from_forward_flow(&client_flow);

    let mut created_new_flow = false;
    let mut remove_after_redirect = false;
    let cached = unsafe { NODEPORT_FWD.get(client_flow) };
    let conntrack = if let Some(nat) = cached.filter(|nat| nat.allocation == allocation) {
        match nat.conntrack.advance_forward(tcp_flags, now_ns) {
            ConntrackVerdict::Reject => {
                record_flow_event(flow_events::INVALID_TRANSITION);
                return Ok(None);
            }
            ConntrackVerdict::Remove => {
                retire_flow(&translated, allocation, now_ns);
                remove_flow_pair(&client_flow, &reverse_flow);
                return Ok(None);
            }
            ConntrackVerdict::Allow(updated) => updated,
            ConntrackVerdict::AllowAndRemove(updated) => {
                remove_after_redirect = true;
                updated
            }
        }
    } else {
        let Some(conntrack) = initial_state else {
            return Ok(None);
        };
        created_new_flow = true;
        conntrack
    };
    let choice = NodePortNat {
        allocation,
        node_ip: entry.node_ip,
        node_port: dst_port,
        host_local,
        _pad: 0,
        client_ip: original_src,
        client_port: src_port,
        _pad2: 0,
        conntrack,
    };

    persist_flow_pair(&client_flow, &reverse_flow, &choice)
        .map_err(|_| IngressDropReason::NatInsertFailure)?;
    if created_new_flow {
        record_flow_event(flow_events::CREATE);
    }

    Ok(Some(remove_after_redirect))
}

/// Key the IPv4 cache by the addresses and ports the backend sees after translation. Close
/// handling uses the same key to remove the entries created here.
#[inline(always)]
fn forward_key_v4(entry: &NodePortEntry, host: &NodePortHost, request: &ForwardV4) -> Flow4 {
    Flow4 {
        src: host.host_ip,
        dst: entry.vip,
        src_port: request.translated.source_port,
        dst_port: entry.vip_port,
        proto: request.translated.protocol,
        pad: 0,
        padding: [0u8; 2],
    }
}

/// Send the recorded IPv4 request through the overlay with the host-access address and
/// assigned source port, so the backend replies to this publisher.
#[inline(never)]
fn forward_v4(
    ctx: &mut TcContext,
    ip_offset: usize,
    entry: &NodePortEntry,
    host: &NodePortHost,
    request: &ForwardV4,
) -> Result<(), IngressDropReason> {
    let ForwardV4 {
        translated,
        original_src,
        src_port,
        tcp_flags,
        ..
    } = *request;
    let proto = translated.protocol;
    let l4_offset = request.l4_offset;
    if proto == IPPROTO_TCP && (tcp_flags & net::TCP_FLAG_SYN) != 0 {
        clamp_tcp_mss(ctx, l4_offset, host.tcp_mss)
            .map_err(|_| IngressDropReason::InvalidL4Header)?;
    }

    if request.host_local == 0 {
        decrement_ipv4_ttl(ctx, ip_offset, request.ttl, proto)
            .map_err(|_| IngressDropReason::RewriteFailure)?;
    }

    if original_src != host.host_ip {
        rewrite_source_v4(ctx, ip_offset, l4_offset, proto, original_src, host.host_ip)
            .map_err(|_| IngressDropReason::RewriteFailure)?;
    }
    rewrite_source_port(ctx, l4_offset, proto, src_port, translated.source_port)
        .map_err(|_| IngressDropReason::RewriteFailure)?;

    rewrite_destination_v4(ctx, ip_offset, l4_offset, proto, entry)
        .map_err(|_| IngressDropReason::RewriteFailure)?;
    let synthetic_eth = EthernetHeader::broadcast_ipv4(host.mac);
    ensure_ethernet(ctx, ip_offset, synthetic_eth)
        .map_err(|_| IngressDropReason::RewriteFailure)?;

    ctx.clone_redirect(entry.overlay_ifindex, 0)
        .map_err(|_| IngressDropReason::RewriteFailure)?;
    Ok(())
}

/// Remove the IPv4 cache entries after forwarding the closing packet. The ownership record
/// keeps the port assigned during the reuse delay, when late replies can still arrive.
#[inline(never)]
fn close_v4_flow(entry: &NodePortEntry, host: &NodePortHost, request: &ForwardV4) {
    retire_flow(&request.translated, request.allocation, flow_now_ns());
    let client_flow = forward_key_v4(entry, host, request);
    let reverse_flow = reverse_key_from_forward_flow(&client_flow);
    remove_flow_pair(&client_flow, &reverse_flow);
}

/// Admit an IPv6 request under the current source rule and assign its source port. The
/// overlay sees the translated request only after the reply lookup is ready.
fn handle_ipv6_packet(
    ctx: &mut TcContext,
    data: usize,
    data_end: usize,
    ip_offset: usize,
) -> Result<IngressOutcome, IngressDropReason> {
    let ip: *mut Ipv6Header = unsafe {
        net::mut_ptr_at(data, data_end, ip_offset)
            .map_err(|_| IngressDropReason::InvalidIpv4Header)?
    };
    let ip_hdr = unsafe { &mut *ip };
    if ip_hdr.version() != 6 {
        return Ok(IngressOutcome::Ignored);
    }

    let l4_offset = ip_offset + mem::size_of::<Ipv6Header>();
    let proto = ip_hdr.next_header;
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return Ok(IngressOutcome::Ignored);
    }

    let (src_port, dst_port, tcp_flags) = parse_transport(data, data_end, l4_offset, proto)
        .map_err(|_| IngressDropReason::InvalidL4Header)?;
    let now_ns = flow_now_ns();
    let key = NodePortKey {
        port: dst_port,
        proto,
        _pad: 0,
    };

    let Some(entry) = (unsafe { NODEPORT_VIPS_V6.get(key) }) else {
        return Ok(IngressOutcome::Ignored);
    };
    if entry.node_ip != ip_hdr.dst || entry.overlay_ifindex == 0 {
        return Ok(IngressOutcome::Ignored);
    }
    if !owns_ipv6_socket(&entry.node_ip, dst_port, proto) {
        return Ok(IngressOutcome::Ignored);
    }

    let original_src = ip_hdr.src;
    let hop_limit = ip_hdr.hop_limit;
    let host_local = u8::from(is_host_local(ctx));
    if host_local == 0 && !ipv6_source_is_allowed(&entry.node_ip, &original_src, dst_port, proto) {
        record_flow_event(flow_events::SOURCE_POLICY_DROP);
        return Ok(IngressOutcome::Denied);
    }

    if host_local == 0 && hop_limit <= 1 {
        return Ok(IngressOutcome::Denied);
    }

    let host = unsafe {
        NODEPORT_HOST_V6
            .get(entry.overlay_ifindex)
            .ok_or(IngressDropReason::MissingHostEntry)?
    };
    let client = ClientFlow {
        client_ip: original_src,
        publication_id: entry.publication_id,
        client_port: src_port,
        origin: host_local,
        padding: [0; 5],
    };
    let mut translated = TranslatedPort {
        overlay_ifindex: entry.overlay_ifindex,
        source_port: 0,
        target_port: entry.vip_port,
        protocol: proto,
        family: 6,
        padding: [0; 2],
    };
    let allow_new = ConntrackMetadata::begin_flow(proto, tcp_flags, now_ns).is_some();
    let allocation = allocate(&client, &mut translated, &entry.vip, now_ns, allow_new);
    if allocation == 0 {
        if !allow_new {
            return Ok(IngressOutcome::Ignored);
        }
        return Err(IngressDropReason::NatInsertFailure);
    }

    let request = ForwardV6 {
        allocation,
        translated,
        original_src,
        src_port,
        dst_port,
        host_local,
        hop_limit,
        tcp_flags,
    };
    let Some(close_after_forward) = record_v6_flow(entry, host, &request)? else {
        return Ok(IngressOutcome::Ignored);
    };
    forward_v6(ctx, ip_offset, entry, host, &request)?;
    if close_after_forward {
        close_v6_flow(entry, host, &request);
    }

    Ok(IngressOutcome::Redirected)
}

/// Saves the IPv6 client address and assigned port across the helpers that rewrite the packet.
struct ForwardV6 {
    allocation: u64,
    translated: TranslatedPort,
    original_src: [u8; 16],
    src_port: u16,
    dst_port: u16,
    host_local: u8,
    hop_limit: u8,
    tcp_flags: u8,
}

/// Update connection tracking for the assigned IPv6 port and save the reverse entry before
/// the backend can reply.
#[inline(never)]
fn record_v6_flow(
    entry: &NodePortEntry6,
    host: &NodePortHost6,
    request: &ForwardV6,
) -> Result<Option<bool>, IngressDropReason> {
    let ForwardV6 {
        allocation,
        translated,
        original_src,
        src_port,
        dst_port,
        host_local,
        tcp_flags,
        ..
    } = *request;
    let now_ns = flow_now_ns();
    let proto = translated.protocol;
    let initial_state = ConntrackMetadata::begin_flow(proto, tcp_flags, now_ns);
    let client_flow = forward_key_v6(entry, host, request);
    let reverse_flow = reverse_key_from_forward_flow_v6(&client_flow);

    let mut created_new_flow = false;
    let mut remove_after_redirect = false;
    let cached = unsafe { NODEPORT_FWD_V6.get(client_flow) };
    let conntrack = if let Some(nat) = cached.filter(|nat| nat.allocation == allocation) {
        match nat.conntrack.advance_forward(tcp_flags, now_ns) {
            ConntrackVerdict::Reject => {
                record_flow_event(flow_events::INVALID_TRANSITION);
                return Ok(None);
            }
            ConntrackVerdict::Remove => {
                retire_flow(&translated, allocation, now_ns);
                remove_flow_pair_v6(&client_flow, &reverse_flow);
                return Ok(None);
            }
            ConntrackVerdict::Allow(updated) => updated,
            ConntrackVerdict::AllowAndRemove(updated) => {
                remove_after_redirect = true;
                updated
            }
        }
    } else {
        let Some(conntrack) = initial_state else {
            return Ok(None);
        };
        created_new_flow = true;
        conntrack
    };
    let choice = NodePortNat6 {
        allocation,
        node_ip: entry.node_ip,
        node_port: dst_port,
        host_local,
        _pad: 0,
        client_ip: original_src,
        client_port: src_port,
        _pad2: 0,
        conntrack,
    };

    persist_flow_pair_v6(&client_flow, &reverse_flow, &choice)
        .map_err(|_| IngressDropReason::NatInsertFailure)?;
    if created_new_flow {
        record_flow_event(flow_events::CREATE);
    }

    Ok(Some(remove_after_redirect))
}

/// Use the translated IPv6 request as the shared key for recording and closing the flow.
#[inline(always)]
fn forward_key_v6(entry: &NodePortEntry6, host: &NodePortHost6, request: &ForwardV6) -> Flow6 {
    Flow6 {
        src: host.host_ip,
        dst: entry.vip,
        src_port: request.translated.source_port,
        dst_port: entry.vip_port,
        proto: request.translated.protocol,
        padding: [0u8; 3],
    }
}

/// Send the recorded IPv6 request through the overlay. Its host-access source address and
/// assigned port direct the backend's reply to this publisher.
#[inline(never)]
fn forward_v6(
    ctx: &mut TcContext,
    ip_offset: usize,
    entry: &NodePortEntry6,
    host: &NodePortHost6,
    request: &ForwardV6,
) -> Result<(), IngressDropReason> {
    let ForwardV6 {
        translated,
        original_src,
        src_port,
        tcp_flags,
        ..
    } = *request;
    let proto = translated.protocol;
    let l4_offset = ip_offset + mem::size_of::<Ipv6Header>();
    if proto == IPPROTO_TCP && (tcp_flags & net::TCP_FLAG_SYN) != 0 {
        clamp_tcp_mss(ctx, l4_offset, host.tcp_mss)
            .map_err(|_| IngressDropReason::InvalidL4Header)?;
    }

    if request.host_local == 0 {
        decrement_ipv6_hop_limit(ctx, ip_offset, request.hop_limit)
            .map_err(|_| IngressDropReason::RewriteFailure)?;
    }

    if original_src != host.host_ip {
        rewrite_source_v6(ctx, ip_offset, proto, &original_src, &host.host_ip)
            .map_err(|_| IngressDropReason::RewriteFailure)?;
    }
    rewrite_source_port(ctx, l4_offset, proto, src_port, translated.source_port)
        .map_err(|_| IngressDropReason::RewriteFailure)?;

    rewrite_destination_v6(ctx, ip_offset, l4_offset, proto, entry)
        .map_err(|_| IngressDropReason::RewriteFailure)?;
    let synthetic_eth = EthernetHeader::broadcast_ipv6(host.mac);
    ensure_ethernet(ctx, ip_offset, synthetic_eth)
        .map_err(|_| IngressDropReason::RewriteFailure)?;

    ctx.clone_redirect(entry.overlay_ifindex, 0)
        .map_err(|_| IngressDropReason::RewriteFailure)?;
    Ok(())
}

/// Start the reuse delay after forwarding the IPv6 closing packet. Removing the cache entries
/// now stops translation while the port remains reserved for late replies.
#[inline(never)]
fn close_v6_flow(entry: &NodePortEntry6, host: &NodePortHost6, request: &ForwardV6) {
    retire_flow(&request.translated, request.allocation, flow_now_ns());
    let client_flow = forward_key_v6(entry, host, request);
    let reverse_flow = reverse_key_from_forward_flow_v6(&client_flow);
    remove_flow_pair_v6(&client_flow, &reverse_flow);
}

/// Locate the L3 header offset, accounting for Ethernet and loopback layouts on both families.
///
/// Loopback devices do not always expose an Ethernet header. We rely on `skb.protocol` and probe
/// offset 0 then 4 (loopback pseudo-header) so local NodePort curls are recognized for both IPv4
/// and IPv6 without requiring a second attach path.
fn locate_l3_offset(
    ctx: &TcContext,
    data: usize,
    data_end: usize,
) -> Result<Option<(u16, usize)>, ()> {
    if let Ok(eth_ptr) = unsafe { net::mut_ptr_at::<EthernetHeader>(data, data_end, 0) } {
        let eth_hdr = unsafe { &mut *eth_ptr };
        let eth_proto = eth_hdr.protocol();
        if eth_proto == ETH_P_IPV4 || eth_proto == ETH_P_IPV6 {
            return Ok(Some((eth_proto, net::ETH_HDR_LEN)));
        }
    }

    let skb_proto = u16::from_be(ctx.skb.protocol() as u16);
    if skb_proto != ETH_P_IPV4 && skb_proto != ETH_P_IPV6 {
        return Ok(None);
    }

    let version = if skb_proto == ETH_P_IPV4 { 4 } else { 6 };
    if l3_version_matches(ctx, 0, version)? {
        return Ok(Some((skb_proto, 0)));
    }
    if l3_version_matches(ctx, LOOPBACK_HDR_LEN, version)? {
        return Ok(Some((skb_proto, LOOPBACK_HDR_LEN)));
    }

    Ok(None)
}

/// Check whether the packet byte at the requested offset matches the expected IP version nibble.
fn l3_version_matches(ctx: &TcContext, offset: usize, expected_version: u8) -> Result<bool, ()> {
    let version_byte: u8 = ctx.load(offset).map_err(|_| ())?;
    Ok((version_byte >> 4) == expected_version)
}

/// Return a monotonic dataplane timestamp for conntrack refresh decisions.
///
/// The public NodePort path shares conntrack metadata across ingress and egress, so both hooks use
/// the same clock source when refreshing state or deciding that a teardown packet should retire a
/// cached pair.
#[inline(always)]
fn flow_now_ns() -> u64 {
    unsafe { bpf_ktime_get_ns() }
}

/// Increment one shared NodePort flow event counter.
#[inline(always)]
fn record_flow_event(event_index: u32) {
    unsafe {
        stats::increment_reason(
            core::ptr::addr_of_mut!(NODEPORT_TC_FLOW_EVENTS),
            event_index,
        );
    }
}

/// Load and validate the fixed TCP header prefix at the provided transport offset.
///
/// NodePort conntrack only needs the stable header prefix and flag byte, but it still rejects
/// packets whose advertised TCP header length would run past the skb data window.
#[inline(always)]
fn read_tcp_header(data: usize, data_end: usize, l4_offset: usize) -> Result<TcpHeader, ()> {
    let tcp: TcpHeader = unsafe { net::read_at(data, data_end, l4_offset).map_err(|_| ())? };
    let header_len = tcp.data_offset();
    if header_len < core::mem::size_of::<TcpHeader>() || data + l4_offset + header_len > data_end {
        return Err(());
    }
    Ok(tcp)
}

/// Read the ports and TCP flags together so classification needs only one transport header read.
#[inline(always)]
fn parse_transport(
    data: usize,
    data_end: usize,
    l4_offset: usize,
    proto: u8,
) -> Result<(u16, u16, u8), ()> {
    if proto == IPPROTO_TCP {
        let tcp = read_tcp_header(data, data_end, l4_offset)?;
        return Ok((tcp.source, tcp.dest, tcp.flags()));
    }
    if proto == IPPROTO_UDP {
        let udp: UdpHeader = unsafe { net::read_at(data, data_end, l4_offset).map_err(|_| ())? };
        return Ok((udp.source, udp.dest, 0));
    }
    Err(())
}

/// Clamp one TCP SYN MSS option to the configured per-network ceiling before redirecting it.
///
/// Mantissa does not translate ICMP fragmentation feedback for the public NAT path, so ingress
/// lowers the advertised MSS up front and leaves non-TCP traffic to explicit PMTU-safe operation.
fn clamp_tcp_mss(ctx: &mut TcContext, l4_offset: usize, max_mss: u16) -> Result<(), ()> {
    if max_mss == 0 {
        return Ok(());
    }

    let tcp = read_tcp_header(ctx.data(), ctx.data_end(), l4_offset)?;
    let header_len = tcp.data_offset();
    if header_len <= core::mem::size_of::<TcpHeader>() {
        return Ok(());
    }

    let Some((option_offset, current_mss)) = find_tcp_mss_option(ctx, l4_offset, header_len)?
    else {
        return Ok(());
    };
    if current_mss <= max_mss {
        return Ok(());
    }

    let old_wire = current_mss.to_be();
    let new_wire = max_mss.to_be();
    ctx.store(option_offset, &new_wire, 0).map_err(|_| ())?;
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(IPPROTO_TCP),
        old_wire as u64,
        new_wire as u64,
        2,
    )
    .map_err(|_| ())?;
    Ok(())
}

/// Scan one TCP header options block for the first MSS option using verifier-friendly `ctx.load`.
///
/// The generic pointer-based helper is convenient for unit tests, but the live tc verifier needs
/// explicit packet loads on bounded offsets so it can prove every option read stays in range.
fn find_tcp_mss_option(
    ctx: &TcContext,
    l4_offset: usize,
    header_len: usize,
) -> Result<Option<(usize, u16)>, ()> {
    let mut cursor = core::mem::size_of::<TcpHeader>();

    for _ in 0..net::TCP_OPTION_SCAN_LIMIT {
        if cursor >= header_len {
            return Ok(None);
        }

        let kind: u8 = ctx.load(l4_offset + cursor).map_err(|_| ())?;
        match kind {
            net::TCP_OPTION_END => return Ok(None),
            net::TCP_OPTION_NOP => {
                cursor = cursor.saturating_add(1);
            }
            net::TCP_OPTION_MSS => {
                let len: u8 = ctx.load(l4_offset + cursor + 1).map_err(|_| ())?;
                if len as usize != net::TCP_OPTION_MSS_LEN
                    || cursor.saturating_add(net::TCP_OPTION_MSS_LEN) > header_len
                {
                    return Ok(None);
                }
                let mss_wire: u16 = ctx.load(l4_offset + cursor + 2).map_err(|_| ())?;
                return Ok(Some((l4_offset + cursor + 2, u16::from_be(mss_wire))));
            }
            _ => {
                let len: u8 = ctx.load(l4_offset + cursor + 1).map_err(|_| ())?;
                if len < 2 {
                    return Ok(None);
                }
                cursor = cursor.saturating_add(len as usize);
            }
        }
    }

    Ok(None)
}

/// Derive the reverse cache key that pairs with one IPv4 NodePort forward flow.
///
/// NodePort ingress rewrites the client-facing tuple into a VIP tuple before redirecting to the
/// overlay, so both directions can reconstruct each other without storing extra key material in
/// the map value.
fn reverse_key_from_forward_flow(flow: &Flow4) -> Flow4 {
    Flow4 {
        src: flow.dst,
        dst: flow.src,
        src_port: flow.dst_port,
        dst_port: flow.src_port,
        proto: flow.proto,
        pad: 0,
        padding: [0u8; 2],
    }
}

/// Derive the reverse cache key that pairs with one IPv6 NodePort forward flow.
///
/// IPv6 NodePort uses the same tuple inversion as IPv4 so ingress and egress can refresh a shared
/// conntrack entry regardless of which side observed the packet first.
fn reverse_key_from_forward_flow_v6(flow: &Flow6) -> Flow6 {
    Flow6 {
        src: flow.dst,
        dst: flow.src,
        src_port: flow.dst_port,
        dst_port: flow.src_port,
        proto: flow.proto,
        padding: [0u8; 3],
    }
}

/// Record both IPv4 lookup directions before the packet can reach the backend.
fn persist_flow_pair(
    forward_key: &Flow4,
    reverse_key: &Flow4,
    entry: &NodePortNat,
) -> Result<(), ()> {
    unsafe {
        NODEPORT_FWD.insert(forward_key, entry, 0).map_err(|_| ())?;
        NODEPORT_REV.insert(reverse_key, entry, 0).map_err(|_| ())?;
    }
    Ok(())
}

/// Record both IPv6 lookup directions before the backend can send a reply.
fn persist_flow_pair_v6(
    forward_key: &Flow6,
    reverse_key: &Flow6,
    entry: &NodePortNat6,
) -> Result<(), ()> {
    unsafe {
        NODEPORT_FWD_V6
            .insert(forward_key, entry, 0)
            .map_err(|_| ())?;
        NODEPORT_REV_V6
            .insert(reverse_key, entry, 0)
            .map_err(|_| ())?;
    }
    Ok(())
}

/// Best-effort remove both directions of one IPv4 NodePort flow pair.
///
/// The public dataplane uses LRU maps, so teardown cleanup must tolerate one side already being
/// gone while still clearing as much stale state as remains.
fn remove_flow_pair(forward_key: &Flow4, reverse_key: &Flow4) {
    record_flow_event(flow_events::CLEAR);
    unsafe {
        let _ = NODEPORT_FWD.remove(forward_key);
        let _ = NODEPORT_REV.remove(reverse_key);
    }
}

/// Best-effort remove both directions of one IPv6 NodePort flow pair.
///
/// IPv6 teardown follows the same relaxed cleanup rule as IPv4 because either direction may have
/// been evicted independently under map pressure.
fn remove_flow_pair_v6(forward_key: &Flow6, reverse_key: &Flow6) {
    record_flow_event(flow_events::CLEAR);
    unsafe {
        let _ = NODEPORT_FWD_V6.remove(forward_key);
        let _ = NODEPORT_REV_V6.remove(reverse_key);
    }
}

/// Rewrite one IPv4 packet destination to the service VIP and backend service port.
#[inline(always)]
fn rewrite_destination_v4(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    entry: &NodePortEntry,
) -> Result<(), ()> {
    let old_dst: u32 = ctx.load(ip_offset + 16).map_err(|_| ())?;
    if old_dst != entry.vip {
        ctx.store(ip_offset + 16, &entry.vip, 0).map_err(|_| ())?;
    }
    ctx.l3_csum_replace(ip_offset + 10, old_dst as u64, entry.vip as u64, 4)
        .map_err(|_| ())?;

    let checksum_offset = l4_checksum_offset(proto);
    ctx.l4_csum_replace(
        l4_offset + checksum_offset,
        old_dst as u64,
        entry.vip as u64,
        (BPF_F_PSEUDO_HDR as u64) | 4,
    )
    .map_err(|_| ())?;

    let dest_offset = l4_offset + 2;
    let old_port: u16 = ctx.load(dest_offset).map_err(|_| ())?;
    if old_port != entry.vip_port {
        ctx.store(dest_offset, &entry.vip_port, 0).map_err(|_| ())?;
        ctx.l4_csum_replace(
            l4_offset + checksum_offset,
            old_port as u64,
            entry.vip_port as u64,
            2,
        )
        .map_err(|_| ())?;
    }

    Ok(())
}

/// Rewrite one IPv4 packet source to the overlay host-access address so replies are routable.
#[inline(always)]
fn rewrite_source_v4(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    old_src: u32,
    new_src: u32,
) -> Result<(), ()> {
    if old_src != new_src {
        ctx.store(ip_offset + 12, &new_src, 0).map_err(|_| ())?;
    }
    ctx.l3_csum_replace(ip_offset + 10, old_src as u64, new_src as u64, 4)
        .map_err(|_| ())?;

    let checksum_offset = l4_checksum_offset(proto);
    ctx.l4_csum_replace(
        l4_offset + checksum_offset,
        old_src as u64,
        new_src as u64,
        (BPF_F_PSEUDO_HDR as u64) | 4,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Rewrite one IPv6 packet destination to the service VIP and backend service port.
#[inline(never)]
fn rewrite_destination_v6(
    ctx: &mut TcContext,
    ip_offset: usize,
    l4_offset: usize,
    proto: u8,
    entry: &NodePortEntry6,
) -> Result<(), ()> {
    let address_offset = ip_offset + mem::offset_of!(Ipv6Header, dst);
    let old_dst: [u8; 16] = ctx.load(address_offset).map_err(|_| ())?;
    ctx.store(address_offset, &entry.vip, 0).map_err(|_| ())?;

    let checksum_delta = ipv6_address_csum_diff(&old_dst, &entry.vip)?;
    let checksum_offset = l4_checksum_offset(proto);
    ctx.l4_csum_replace(
        l4_offset + checksum_offset,
        0,
        checksum_delta,
        BPF_F_PSEUDO_HDR as u64,
    )
    .map_err(|_| ())?;

    let dest_offset = l4_offset + 2;
    let old_port: u16 = ctx.load(dest_offset).map_err(|_| ())?;
    if old_port != entry.vip_port {
        ctx.store(dest_offset, &entry.vip_port, 0).map_err(|_| ())?;
        ctx.l4_csum_replace(
            l4_offset + checksum_offset,
            old_port as u64,
            entry.vip_port as u64,
            2,
        )
        .map_err(|_| ())?;
    }

    Ok(())
}

/// Rewrite one IPv6 packet source to the overlay host-access address so replies are routable.
#[inline(never)]
fn rewrite_source_v6(
    ctx: &mut TcContext,
    ip_offset: usize,
    proto: u8,
    old_src: &[u8; 16],
    new_src: &[u8; 16],
) -> Result<(), ()> {
    let address_offset = ip_offset + mem::offset_of!(Ipv6Header, src);
    ctx.store(address_offset, new_src, 0).map_err(|_| ())?;

    let checksum_delta = ipv6_address_csum_diff(old_src, new_src)?;
    let l4_offset = ip_offset + mem::size_of::<Ipv6Header>();
    ctx.l4_csum_replace(
        l4_offset + l4_checksum_offset(proto),
        0,
        checksum_delta,
        BPF_F_PSEUDO_HDR as u64,
    )
    .map_err(|_| ())?;

    Ok(())
}

/// Write the assigned source port into the TCP or UDP header and adjust its checksum so the
/// backend accepts the translated request.
#[inline(never)]
fn rewrite_source_port(
    ctx: &mut TcContext,
    l4_offset: usize,
    proto: u8,
    original: u16,
    translated: u16,
) -> Result<(), ()> {
    if original != translated {
        ctx.store(l4_offset, &translated, 0).map_err(|_| ())?;
        ctx.l4_csum_replace(
            l4_offset + l4_checksum_offset(proto),
            original as u64,
            translated as u64,
            2,
        )
        .map_err(|_| ())?;
    }
    Ok(())
}

/// Handle a manager request submitted through BPF test-run. The in-kernel reclaimer checks
/// the deadline under the same lock used by the packet hooks to renew the allocation.
#[classifier]
pub fn nodeport_flow_reclaim(ctx: TcContext) -> i32 {
    let Ok(request) = ctx.load::<ReclaimRequest>(net::ETH_HDR_LEN) else {
        return 0;
    };
    let now_ns = flow_now_ns();
    if request.allocation != 0 {
        retire_flow(&request.port, request.allocation, now_ns);
    }
    i32::from(reclaim_port(
        &request.port,
        now_ns,
        mantissa_ebpf::nodeport_flow_keys::PORT_REUSE_NS,
    ))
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

/// Ensure NodePort packets expose a usable Ethernet header before redirecting them to the overlay.
///
/// Physical ingress packets already carry a real Ethernet header and should be preserved. Locally
/// generated loopback traffic either lacks L2 entirely or exposes a zeroed placeholder slot. In
/// those cases we materialize a synthetic Ethernet header so the bridge and overlay path can
/// forward the skb like a normal frame.
fn ensure_ethernet(
    ctx: &mut TcContext,
    ip_offset: usize,
    synthetic_eth: EthernetHeader,
) -> Result<(), ()> {
    if ip_offset == net::ETH_HDR_LEN {
        let eth: EthernetHeader = ctx.load(0).map_err(|_| ())?;
        if !eth.has_zero_addresses() {
            return Ok(());
        }
        ctx.store(0, &synthetic_eth, 0).map_err(|_| ())?;
        return Ok(());
    }

    let delta = net::ETH_HDR_LEN as i32 - ip_offset as i32;
    let flags = (BPF_F_ADJ_ROOM_ENCAP_L2_ETH | BPF_F_ADJ_ROOM_NO_CSUM_RESET) as u64;
    ctx.adjust_room(delta, BPF_ADJ_ROOM_MAC, flags)
        .map_err(|_| ())?;
    ctx.store(0, &synthetic_eth, 0).map_err(|_| ())?;
    Ok(())
}

#[cfg(test)]
/// Provide a dummy entry point for host-side testing builds.
fn main() {}

#[cfg(not(test))]
/// Trap panics in eBPF programs by spinning.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
