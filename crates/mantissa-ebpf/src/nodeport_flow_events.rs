//! Slots shared by both NodePort classifiers and the userspace diagnostics reader.

#[cfg(not(target_arch = "bpf"))]
pub const MAP_NAME: &str = "NODEPORT_TC_FLOW_EVENTS";

pub const CREATE_V4: u32 = 0;
pub const RETIRE_V4: u32 = 1;
pub const REVERSE_MISS: u32 = 2;
pub const INVALID_TRANSITION: u32 = 3;
pub const RETURN_BYPASS: u32 = 4;
pub const SOURCE_POLICY_DROP: u32 = 5;
pub const CREATE_V6: u32 = 6;
pub const RETIRE_V6: u32 = 7;
pub const FLOW_MAP_INSERT_FAILURE: u32 = 8;

pub const COUNT: u32 = FLOW_MAP_INSERT_FAILURE + 1;

#[cfg(target_arch = "bpf")]
#[aya_ebpf::macros::map]
static mut NODEPORT_TC_FLOW_EVENTS: aya_ebpf::maps::PerCpuArray<u64> =
    aya_ebpf::maps::PerCpuArray::with_max_entries(COUNT, 0);

/// Count a packet decision or ownership change across both public packet hooks.
#[cfg(target_arch = "bpf")]
#[inline(always)]
pub fn record(event: u32) {
    unsafe {
        crate::stats::increment_reason(core::ptr::addr_of_mut!(NODEPORT_TC_FLOW_EVENTS), event)
    };
}
