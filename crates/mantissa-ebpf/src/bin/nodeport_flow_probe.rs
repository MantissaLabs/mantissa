#![cfg_attr(target_arch = "bpf", no_std, no_main)]

#[cfg(target_arch = "bpf")]
use aya_ebpf::{macros::classifier, programs::TcContext};
#[cfg(target_arch = "bpf")]
use mantissa_ebpf::{
    net::ETH_HDR_LEN,
    nodeport_flow_keys::{FlowProbe, PROBE_ALLOCATE, PROBE_RECLAIM, PROBE_REPLY, PROBE_REQUEST},
    nodeport_flows::{allocate, claim_flow, reclaim_port, reply_owner},
    nodeport_source_keys::SourcePolicyProbe,
    nodeport_source_policy::source_is_allowed,
};

/// Exercise the flow maps in the kernel without attaching to a network interface.
/// The test provides the clock and receives the selected port or original client.
#[cfg(target_arch = "bpf")]
#[classifier]
pub fn nodeport_flow_probe(ctx: TcContext) -> i32 {
    let Ok(probe) = ctx.load::<FlowProbe>(ETH_HDR_LEN) else {
        return 0;
    };

    match probe.operation {
        PROBE_REQUEST | PROBE_ALLOCATE => {
            let mut port = probe.port;
            let allocation = if probe.operation == PROBE_ALLOCATE {
                allocate(&probe.client, &mut port, &probe.vip, probe.now_ns, true)
            } else {
                claim_flow(
                    &probe.client,
                    &mut port,
                    &probe.vip,
                    probe.now_ns,
                    probe.idle_ns,
                )
            };
            if allocation == 0 {
                return 0;
            }
            i32::from(ctx.store(ETH_HDR_LEN, &port.source_port, 0).is_ok())
        }
        PROBE_REPLY => {
            let Some(owner) = reply_owner(&probe.port, &probe.vip, probe.now_ns, probe.idle_ns)
            else {
                return 0;
            };
            i32::from(ctx.store(ETH_HDR_LEN, &owner.client, 0).is_ok())
        }
        PROBE_RECLAIM => i32::from(reclaim_port(
            &probe.port,
            probe.now_ns,
            probe.reuse_delay_ns,
        )),
        _ => 0,
    }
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
