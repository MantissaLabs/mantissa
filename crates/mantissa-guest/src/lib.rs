//! Guest control shared by the host client and the init process inside a microVM.
//! This crate stays independent of the host runtime so it can be built as init.

#![cfg_attr(test, allow(clippy::unwrap_used))]

#[cfg(feature = "artifact")]
pub mod artifact;

#[cfg(target_os = "linux")]
mod cgroup;
#[cfg(target_os = "linux")]
pub mod client;
#[cfg(target_os = "linux")]
mod codec;
#[cfg(target_os = "linux")]
mod connection;
#[cfg(target_os = "linux")]
mod interactive;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
mod logs;
#[cfg(target_os = "linux")]
pub mod model;
mod protocol;
#[cfg(target_os = "linux")]
mod rpc;
#[cfg(target_os = "linux")]
mod supervisor;
#[cfg(all(test, target_os = "linux"))]
mod tests;
#[cfg(target_os = "linux")]
mod transport;

#[cfg(target_os = "linux")]
pub use cgroup::cgroup_usage;
#[cfg(target_os = "linux")]
pub use linux::filesystem_uuid;
#[cfg(target_os = "linux")]
pub use rpc::serve;
#[cfg(target_os = "linux")]
pub use supervisor::Supervisor;

pub use protocol::PROTOCOL;

pub const BUILD: &str = env!("MANTISSA_GUEST_BUILD");
pub const PORT: u32 = 10789;

/// Matches the serial Firecracker 1.18 exposes for an already opened backing file or
/// block device. Firecracker uses host device and inode metadata, not the logical drive
/// name, truncated to 20 bytes.
/// The filesystem UUID must also match because different files can share a serial prefix.
#[cfg(target_os = "linux")]
pub fn drive_serial(file: &std::fs::File) -> std::io::Result<String> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata()?;
    let mut serial = format!("{}{}{}", metadata.dev(), metadata.rdev(), metadata.ino());
    serial.truncate(20);

    Ok(serial)
}

/// Builds kernel arguments that select the guest console and bind init to this boot.
#[cfg(target_os = "linux")]
pub fn boot_arguments(launch: &str) -> anyhow::Result<String> {
    linux::validate_launch(launch)?;

    Ok(format!(
        "console=ttyS0 reboot=k panic=1 rdinit=/init mantissa.launch={launch}"
    ))
}

/// Initializes PID 1 and accepts host control connections for this VM's workload.
#[cfg(target_os = "linux")]
pub async fn run_init() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::getpid() } == 1,
        "guest init must run as PID 1"
    );

    linux::initialize()?;
    let launch = linux::launch_identity(&std::fs::read_to_string("/proc/cmdline")?)?;
    let sandbox_ready = match linux::check_sandbox().await {
        Ok(()) => true,
        Err(error) => {
            eprintln!("guest sandbox check failed: {error:#}");
            false
        }
    };
    let supervisor = Supervisor::new(sandbox_ready)?;

    let listener = transport::VsockListener::bind(PORT)?;
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));

    loop {
        let stream = listener.accept_host().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };

        let supervisor = supervisor.clone();
        let identity = model::Identity::for_build(BUILD, launch.clone());
        tokio::task::spawn_local(async move {
            let _permit = permit;
            let _ = serve(stream, identity, supervisor).await;
        });
    }
}
