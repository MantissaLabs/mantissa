use std::ffi::CString;
use std::io;
use std::os::unix::process::CommandExt;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use mantissa_sandbox_policy::{MANTISSA_SANDBOX_HELPER_PATH, MANTISSA_SANDBOX_POLICY_ENV_VAR};
use rustix::thread::{CapabilitySet, CapabilitySets};

use crate::model::Configuration;

/// Uses the trusted helper for every sandboxed child so exec cannot broaden the main
/// process policy.
pub(crate) fn command(
    arguments: &[String],
    configuration: &Configuration,
    guest: bool,
) -> Result<Command> {
    let mut command = if guest && configuration.sandbox.is_some() {
        let mut command = Command::new(MANTISSA_SANDBOX_HELPER_PATH);
        command.arg("--").args(arguments);

        command
    } else {
        let mut command = Command::new(&arguments[0]);
        command.args(&arguments[1..]);

        command
    };
    command
        .env_clear()
        .envs(configuration.environment.iter().cloned());

    if guest && configuration.gpu_count > 0 {
        for (name, default) in [
            ("LD_LIBRARY_PATH", ""),
            ("PATH", "/usr/local/bin:/usr/bin:/bin"),
        ] {
            let existing = configuration
                .environment
                .iter()
                .find(|(key, _)| key == name)
                .map_or(default, |(_, value)| value.as_str());
            let mut path = String::from("/mantissa-nvidia");
            if !existing.is_empty() {
                path.push(':');
                path.push_str(existing);
            }
            command.env(name, path);
        }
    }

    if guest && let Some(policy) = &configuration.sandbox {
        command.env(MANTISSA_SANDBOX_POLICY_ENV_VAR, policy.encode_env_value()?);
    }

    Ok(command)
}

/// Prepares all owned data before fork, then restricts the child without invoking the
/// Rust runtime.
pub(crate) fn prepare_child(
    command: &mut Command,
    configuration: &Configuration,
    guest: bool,
    terminal: bool,
) -> Result<()> {
    let directory = CString::new(configuration.directory.as_str())?;
    let uid = configuration.uid;
    let gid = configuration.gid;
    let groups = configuration.groups.clone();
    let last_capability = if guest {
        std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")?
            .trim()
            .parse::<u32>()
            .context("read guest capability range")?
    } else {
        0
    };
    ensure!(last_capability < 64, "unsupported guest capability range");

    let allowed = CapabilitySet::CHOWN
        | CapabilitySet::DAC_OVERRIDE
        | CapabilitySet::FOWNER
        | CapabilitySet::FSETID
        | CapabilitySet::KILL
        | CapabilitySet::SETUID
        | CapabilitySet::SETGID
        | CapabilitySet::NET_BIND_SERVICE
        | CapabilitySet::SETFCAP;

    // Only prepared values and async-signal-safe kernel operations are used after fork.
    unsafe {
        command.pre_exec(move || {
            if terminal {
                // The session leader must own its terminal for job control and resize signals.
                if libc::setsid() < 0 || libc::ioctl(libc::STDOUT_FILENO, libc::TIOCSCTTY, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
            } else if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if !guest {
                return Ok(());
            }

            for number in 0..=last_capability {
                if allowed.bits() & (1u64 << number) == 0
                    && libc::prctl(libc::PR_CAPBSET_DROP, number as libc::c_ulong, 0, 0, 0) != 0
                {
                    return Err(io::Error::last_os_error());
                }
            }

            if libc::chroot(c"/workload".as_ptr()) != 0
                || libc::chdir(directory.as_ptr()) != 0
                || libc::setgroups(groups.len(), groups.as_ptr()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::prctl(
                    libc::PR_CAP_AMBIENT,
                    libc::PR_CAP_AMBIENT_CLEAR_ALL,
                    0,
                    0,
                    0,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }

            let permitted = if uid == 0 {
                allowed
            } else {
                CapabilitySet::empty()
            };
            rustix::thread::set_capabilities(
                None,
                CapabilitySets {
                    effective: permitted,
                    permitted,
                    inheritable: CapabilitySet::empty(),
                },
            )
            .map_err(|error| io::Error::from_raw_os_error(error.raw_os_error()))?;

            // Marking descriptors close-on-exec preserves Rust's spawn error pipe until
            // exec.
            if libc::syscall(
                libc::SYS_close_range,
                3u32,
                u32::MAX,
                libc::CLOSE_RANGE_CLOEXEC,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        });
    }

    Ok(())
}
