//! Guest control shared by the host client and the init process inside a microVM.
//! This crate stays independent of the host runtime so it can be built as init.

#![cfg(target_os = "linux")]
#![cfg_attr(test, allow(clippy::unwrap_used))]

mod cgroup;
pub mod client;
mod codec;
mod connection;
mod linux;
mod logs;
pub mod model;
mod rpc;
mod supervisor;
#[cfg(test)]
mod tests;
mod transport;

pub use rpc::serve;
pub use supervisor::Supervisor;

pub const PROTOCOL: &str = env!("MANTISSA_GUEST_PROTOCOL");
pub const BUILD: &str = env!("MANTISSA_GUEST_BUILD");
pub const PORT: u32 = 10789;

/// Builds kernel arguments that select the guest console and bind init to this boot.
pub fn boot_arguments(launch: &str) -> anyhow::Result<String> {
    linux::validate_launch(launch)?;

    Ok(format!(
        "console=ttyS0 reboot=k panic=1 rdinit=/init mantissa.launch={launch}"
    ))
}

/// Initializes PID 1 and accepts host control connections for this VM's workload.
pub async fn run_init() -> anyhow::Result<()> {
    anyhow::ensure!(
        unsafe { libc::getpid() } == 1,
        "guest init must run as PID 1"
    );

    linux::initialize()?;
    let launch = linux::launch_identity(&std::fs::read_to_string("/proc/cmdline")?)?;
    let supervisor = Supervisor::new()?;

    let listener = transport::VsockListener::bind(PORT)?;
    let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(16));

    loop {
        let stream = listener.accept_host().await?;
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };

        let supervisor = supervisor.clone();
        let identity = model::Identity::current(launch.clone());
        tokio::task::spawn_local(async move {
            let _permit = permit;
            let _ = serve(stream, identity, supervisor).await;
        });
    }
}
