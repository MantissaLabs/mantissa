#![cfg_attr(target_arch = "bpf", no_std, no_main)]

#[cfg(target_arch = "bpf")]
use aya_ebpf::{macros::classifier, programs::TcContext};
#[cfg(target_arch = "bpf")]
#[path = "../nodeport.rs"]
#[allow(dead_code)]
mod nodeport;
#[cfg(target_arch = "bpf")]
use mantissa_ebpf::net::ETH_HDR_LEN;
#[cfg(target_arch = "bpf")]
use nodeport::{
    nodeport_flow_keys::{
        FlowIndex, FlowProbe, FlowTarget, PROBE_ALLOCATE, PROBE_RECLAIM, PROBE_REPLY, PROBE_REQUEST,
    },
    nodeport_flows::{allocate, claim_flow, reclaim_port, reply_owner},
    nodeport_source_keys::SourcePolicyProbe,
    nodeport_source_policy::source_is_allowed,
};

/// Exercise the flow maps in the kernel without attaching to a network interface.
/// The test provides the clock and receives the selected port or original client.
#[cfg(target_arch = "bpf")]
#[classifier]
pub fn nodeport_flow_probe(ctx: TcContext) -> i32 {
    let operation_offset = ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, operation);
    match ctx.load::<u32>(operation_offset) {
        Ok(PROBE_REQUEST) => probe_request(&ctx, false),
        Ok(PROBE_ALLOCATE) => probe_request(&ctx, true),
        Ok(PROBE_REPLY) => probe_reply(&ctx),
        Ok(PROBE_RECLAIM) => probe_reclaim(&ctx),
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
        allocate::<false>(&client, &mut target, now_ns, 0)
    } else {
        let Ok(idle_ns) = ctx.load(ETH_HDR_LEN + core::mem::offset_of!(FlowProbe, idle_ns)) else {
            return 0;
        };
        claim_flow(&client, &mut target, now_ns, idle_ns)
    };
    if allocation == 0 {
        return 0;
    }

    i32::from(
        ctx.store(ETH_HDR_LEN, &target.index.port.source_port, 0)
            .is_ok(),
    )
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

/// Provide an entry point for host builds of the eBPF workspace.
#[cfg(not(target_arch = "bpf"))]
fn main() {}

/// Keep the test classifier independent of a userspace panic runtime.
#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
