use std::fs;
use std::io;

use anyhow::{Context, Result, ensure};

use crate::model::Configuration;

mod filesystem;
mod network;
mod process;
mod validation;

pub(crate) use filesystem::sync_workload;
pub(crate) use process::command;
pub(crate) use process::prepare_child;
pub(crate) use validation::{validate, validate_command};

/// Reads the host's boot identity and rejects missing or conflicting kernel arguments.
pub(crate) fn launch_identity(command_line: &str) -> Result<String> {
    let mut values = command_line
        .split_whitespace()
        .filter_map(|word| word.strip_prefix("mantissa.launch="));
    let launch = values
        .next()
        .context("guest boot is missing mantissa.launch")?;

    validate_launch(launch)?;
    ensure!(
        values.next().is_none(),
        "guest boot contains multiple launch identities"
    );

    Ok(launch.to_owned())
}

/// Rejects launch identifiers that could introduce additional kernel arguments.
pub(crate) fn validate_launch(launch: &str) -> Result<()> {
    ensure!(
        !launch.is_empty()
            && launch.len() <= 128
            && launch
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'),
        "invalid guest launch identity"
    );

    Ok(())
}

/// Mounts supervisor filesystems before configuration without exposing them to the
/// application.
pub(crate) fn initialize() -> Result<()> {
    use nix::mount::{MsFlags, mount};

    for (target, kind, flags, options) in [
        (
            "/proc",
            "proc",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            "",
        ),
        (
            "/sys",
            "sysfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            "",
        ),
        (
            "/dev",
            "devtmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
            "mode=0755",
        ),
        (
            "/run",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            "mode=0700",
        ),
        (
            "/tmp",
            "tmpfs",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            "mode=1777",
        ),
        (
            "/sys/fs/cgroup",
            "cgroup2",
            MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
            "",
        ),
    ] {
        fs::create_dir_all(target)?;
        mount(Some(kind), target, Some(kind), flags, Some(options))?;
    }

    let limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    ensure!(
        unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limits) } == 0,
        "disable guest core dumps: {}",
        io::Error::last_os_error()
    );
    nix::sys::prctl::set_dumpable(false).context("protect guest supervisor memory")?;
    fs::create_dir_all("/workload")?;

    Ok(())
}

/// Completes immutable setup before the first application or exec process may start.
pub(crate) async fn configure(configuration: &Configuration) -> Result<()> {
    filesystem::configure(configuration)?;
    crate::cgroup::configure(&configuration.limits)?;
    network::configure(configuration).await
}

/// Checks configured mounts on retries without changing a running application's files or
/// limits.
pub(crate) fn verify(configuration: &Configuration) -> Result<()> {
    filesystem::verify(configuration)
}

/// Rejects unavailable disks and interfaces before the supervisor retains its first
/// configuration.
pub(crate) async fn preflight(configuration: &Configuration) -> Result<()> {
    filesystem::preflight(configuration)?;
    network::preflight(configuration).await?;

    if configuration.sandbox.is_some() {
        ensure!(
            fs::metadata("/mantissa-sandbox-init")?.is_file(),
            "guest sandbox helper is unavailable"
        );
        let abi = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::null::<libc::c_void>(),
                0,
                1,
            )
        };
        ensure!(abi >= 3, "guest sandbox requires Landlock ABI 3 or newer");
    }

    Ok(())
}
