#![cfg_attr(target_arch = "bpf", no_std, no_main, allow(static_mut_refs))]

#[cfg(target_arch = "bpf")]
#[path = "../../nodeport/mod.rs"]
#[allow(dead_code)]
mod nodeport;
#[cfg(target_arch = "bpf")]
mod program;

/// Let Cargo build this binary on the host without linking the kernel classifier.
#[cfg(not(target_arch = "bpf"))]
fn main() {}

/// Handle kernel panics without a userspace runtime.
#[cfg(target_arch = "bpf")]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
