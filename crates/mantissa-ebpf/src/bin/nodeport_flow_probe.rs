#![cfg_attr(target_arch = "bpf", no_std, no_main)]

#[cfg(target_arch = "bpf")]
use aya_ebpf::{macros::classifier, programs::TcContext};
#[cfg(target_arch = "bpf")]
#[path = "../nodeport/mod.rs"]
#[allow(dead_code)]
mod nodeport;
#[cfg(target_arch = "bpf")]
use mantissa_ebpf::net::{Ipv6Header, ETH_HDR_LEN};
#[cfg(target_arch = "bpf")]
use nodeport::{
    checksum::{rewrite_transport_port, DESTINATION_PORT_OFFSET, UDP_PROTOCOL},
    flow_keys::{
        FlowIndex, FlowProbe, FlowTarget, PROBE_ADVANCE, PROBE_ALLOCATE, PROBE_RECLAIM,
        PROBE_REPLY, PROBE_REQUEST,
    },
    flows::{advance_flow, allocate, claim_flow, lookup_assignment, reclaim_port, reply_owner},
    source_keys::SourcePolicyProbe,
    source_policy::source_is_allowed,
};

/// Exercise the flow maps in the kernel without attaching to a network interface.
/// The test provides the clock and receives the translated tuple or original client.
#[cfg(target_arch = "bpf")]
#[classifier]
pub fn nodeport_flow_probe(ctx: TcContext) -> i32 {
    let operation_offset = ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, operation);
    match ctx.load::<u32>(operation_offset) {
        Ok(PROBE_REQUEST) => probe_request(&ctx, false),
        Ok(PROBE_ALLOCATE) => probe_request(&ctx, true),
        Ok(PROBE_REPLY) => probe_reply(&ctx),
        Ok(PROBE_RECLAIM) => probe_reclaim(&ctx),
        Ok(PROBE_ADVANCE) => probe_advance(&ctx),
        _ => 0,
    }
}

/// Claim a test port with either the production allocator or one supplied candidate.
#[cfg(target_arch = "bpf")]
#[inline(never)]
fn probe_request(ctx: &TcContext, allocate_port: bool) -> i32 {
    let Ok(client) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, client)) else {
        return 0;
    };
    let Ok(port) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, port)) else {
        return 0;
    };
    let Ok(now_ns) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, now_ns)) else {
        return 0;
    };
    let Ok(public_port) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, public_port))
    else {
        return 0;
    };
    let mut target = FlowTarget {
        index: FlowIndex {
            port,
            ..FlowIndex::default()
        },
        public_port,
        ..FlowTarget::default()
    };

    let allocation = if allocate_port {
        let Ok(tcp_flags) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, tcp_flags))
        else {
            return 0;
        };
        allocate(&client, &mut target, now_ns, tcp_flags)
    } else {
        let Ok(idle_ns) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, idle_ns)) else {
            return 0;
        };
        claim_flow(&client, &mut target, now_ns, idle_ns)
    };
    if allocation == 0 {
        return 0;
    }

    i32::from(ctx.store(ETH_HDR_LEN, &target.index.port, 0).is_ok())
}

/// Find the assignment in the packet's direction before applying its TCP flags.
#[cfg(target_arch = "bpf")]
#[inline(never)]
fn probe_advance(ctx: &TcContext) -> i32 {
    let Ok(probe) = ctx.load::<FlowProbe>(ETH_HDR_LEN) else {
        return 0;
    };
    let reverse = probe.reverse != 0;
    let allocation = if reverse {
        let Some(owner) = reply_owner(&probe.port, probe.now_ns) else {
            return 0;
        };
        owner.issued_at_ns
    } else {
        let mut target = FlowTarget::default();
        let allocation = lookup_assignment(&probe.client, &mut target, probe.now_ns);
        if allocation == 0 || target.index.port != probe.port {
            return 0;
        }
        allocation
    };

    i32::from(advance_flow(
        &probe.port,
        allocation,
        probe.now_ns,
        probe.tcp_flags,
        reverse,
    ))
}

/// Return the client recorded for a live translated tuple at the fixture's clock.
#[cfg(target_arch = "bpf")]
#[inline(never)]
fn probe_reply(ctx: &TcContext) -> i32 {
    let Ok(port) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, port)) else {
        return 0;
    };
    let Ok(now_ns) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, now_ns)) else {
        return 0;
    };
    let Some(owner) = reply_owner(&port, now_ns) else {
        return 0;
    };

    i32::from(ctx.store(ETH_HDR_LEN, &owner.client, 0).is_ok())
}

/// Submit a reclaim operation with the fixture's clock and reuse deadline.
#[cfg(target_arch = "bpf")]
#[inline(never)]
fn probe_reclaim(ctx: &TcContext) -> i32 {
    let Ok(probe) = ctx.load::<FlowProbe>(ETH_HDR_LEN) else {
        return 0;
    };

    i32::from(reclaim_port(
        &probe.port,
        probe.now_ns,
        probe.reuse_delay_ns,
    ))
}

/// Run the source policy lookup in the kernel with a supplied socket and client address.
#[cfg(target_arch = "bpf")]
#[classifier]
pub fn nodeport_source_policy_probe(ctx: TcContext) -> i32 {
    let Ok(probe) = ctx.load::<SourcePolicyProbe>(ETH_HDR_LEN) else {
        return 0;
    };

    i32::from(source_is_allowed(&probe.socket, &probe.client_address))
}

/// Rewrite an IPv6 UDP destination port using the same checksum code as NodePort.
#[cfg(target_arch = "bpf")]
#[classifier]
pub fn nodeport_udp_checksum_probe(mut ctx: TcContext) -> i32 {
    const BACKEND_PORT: u16 = 8080;
    let transport_offset = ETH_HDR_LEN + core::mem::size_of::<Ipv6Header>();
    let Ok(destination) = ctx.load(transport_offset + DESTINATION_PORT_OFFSET) else {
        return 0;
    };

    i32::from(
        rewrite_transport_port(
            &mut ctx,
            transport_offset,
            DESTINATION_PORT_OFFSET,
            UDP_PROTOCOL,
            destination,
            BACKEND_PORT.to_be(),
        )
        .is_ok(),
    )
}

/// Provide an entry point for host builds of the eBPF workspace.
#[cfg(not(target_arch = "bpf"))]
fn main() {}

/// Keep the test classifier independent of a userspace panic runtime.
#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
