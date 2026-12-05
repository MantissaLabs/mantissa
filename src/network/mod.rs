pub(crate) mod addressing;
pub mod allocator;
pub mod attachment;
pub mod bpf;
pub mod claims;
pub mod controller;
pub mod defaults;
pub mod discovery;
#[cfg(target_os = "linux")]
pub(crate) mod embedded_bpf;
pub mod events;
pub mod gossip;
pub mod lb;
pub(crate) mod map_capacity;
pub(crate) mod naming;
pub mod nodeport;
pub mod registry;
pub mod service;
pub mod snat;
pub mod transition;
pub mod types;
pub mod wireguard;

/// UDP destination port for Mantissa VXLAN packets.
#[cfg(target_os = "linux")]
const VXLAN_PORT: u16 = 4789;

/// Keeps tests that read or program kernel maps in the local privileged networking suite.
#[cfg(all(target_os = "linux", any(test, feature = "testkit")))]
pub fn privileged_networking_enabled(label: &str) -> bool {
    const FLAG: &str = "MANTISSA_RUN_NETWORKING_TESTS";
    if std::env::var_os(FLAG).is_none() {
        eprintln!("Skipping {label}. Set {FLAG}=1 to run privileged networking tests.");
        return false;
    }

    assert!(
        nix::unistd::Uid::effective().is_root(),
        "{FLAG} requires root privileges for {label}"
    );
    true
}
