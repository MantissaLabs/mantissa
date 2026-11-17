use std::fs;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use procfs::process::{ProcState, Process};
use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};
use uuid::Uuid;

use crate::runtime::records::RuntimeProcessIdentity;

/// A verified pidfd addresses the original process even if Linux later reuses its PID.
pub(super) struct OwnedProcess {
    fd: OwnedFd,
}

impl OwnedProcess {
    /// Checks boot identity, start time, user, jail, executable, and cgroup before adoption.
    /// Each procfs read uses the same opened process directory through the procfs crate.
    /// A reused PID means the saved process has exited, never permission to signal its replacement.
    pub(super) fn open(
        identity: RuntimeProcessIdentity,
        host_boot_id: Uuid,
        uid: u32,
        jail: &Path,
        cgroup: &Path,
    ) -> Result<Option<Self>> {
        if identity.host_boot_id != host_boot_id {
            return Ok(None);
        }

        let pid = Pid::from_raw(i32::try_from(identity.pid)?).context("invalid saved VMM PID")?;
        let fd = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::SRCH) => return Ok(None),
            Err(error) => return Err(error).context("open VMM pidfd"),
        };
        let process = match Process::new(pid.as_raw_nonzero().get()) {
            Ok(process) => process,
            Err(procfs::ProcError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error).context("open VMM process directory"),
        };
        let stat = match process.stat() {
            Ok(stat) => stat,
            Err(procfs::ProcError::NotFound(_)) => return Ok(None),
            Err(error) => return Err(error).context("read VMM process identity"),
        };

        if matches!(stat.state()?, ProcState::Zombie | ProcState::Dead) {
            return Ok(None);
        }

        if stat.starttime != identity.start_time_ticks {
            return Ok(None);
        }
        let credentials = process.status()?;
        ensure!(
            credentials.ruid == uid
                && credentials.euid == uid
                && credentials.rgid == uid
                && credentials.egid == uid,
            "VMM process credentials do not match its jail"
        );

        let actual_root = process.open_relative("root")?.metadata()?;
        let expected_root = fs::metadata(jail)?;
        ensure!(
            same_file(&actual_root, &expected_root),
            "VMM process root does not match its jail"
        );

        let actual_executable = process.open_relative("exe")?.metadata()?;
        let expected_executable = fs::metadata(jail.join("firecracker"))?;
        ensure!(
            same_file(&actual_executable, &expected_executable),
            "VMM executable does not match its jail"
        );

        let expected_group = format!("/{}", cgroup.strip_prefix("/sys/fs/cgroup")?.display());
        ensure!(
            process
                .cgroups()?
                .0
                .iter()
                .any(|group| group.hierarchy == 0 && group.pathname == expected_group),
            "VMM process is outside its owned cgroup"
        );

        Ok(Some(Self { fd }))
    }

    /// Captures process start identity only from the instance's recorded cgroup.
    /// This recovers a crash between jailer spawn and saving the child PID.
    pub(super) fn discover(
        host_boot_id: Uuid,
        uid: u32,
        jail: &Path,
        cgroup: &Path,
    ) -> Result<Option<(RuntimeProcessIdentity, Self)>> {
        let pids = members(cgroup)?;
        ensure!(
            pids.len() <= 1,
            "instance cgroup contains unexpected processes"
        );
        let Some(pid) = pids.first().copied() else {
            return Ok(None);
        };
        let process = Process::new(i32::try_from(pid)?)?;
        let stat = process.stat()?;
        let identity = RuntimeProcessIdentity {
            pid,
            start_time_ticks: stat.starttime,
            host_boot_id,
        };

        Ok(Self::open(identity, host_boot_id, uid, jail, cgroup)?
            .map(|process| (identity, process)))
    }

    /// Sends SIGKILL through the verified descriptor and waits for kernel-confirmed process exit.
    pub(super) async fn terminate(self) -> Result<()> {
        match pidfd_send_signal(&self.fd, Signal::KILL) {
            Ok(()) | Err(rustix::io::Errno::SRCH) => {}
            Err(error) => return Err(error).context("terminate owned VMM"),
        }

        // The descriptor is exclusively owned here and AsyncFd keeps it open until
        // deregistration. No other thread can close or replace the monitored pidfd.
        let readiness =
            unsafe { tokio::io::unix::AsyncFd::register(self.fd) }.map_err(std::io::Error::from)?;
        let _ready = tokio::time::timeout(std::time::Duration::from_secs(5), readiness.readable())
            .await
            .context("owned VMM did not exit after SIGKILL")??;

        Ok(())
    }
}

/// Reads only this instance's bounded cgroup membership, never a host-wide process scan.
pub(super) fn members(cgroup: &Path) -> Result<Vec<u32>> {
    let bytes = match fs::read_to_string(cgroup.join("cgroup.procs")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error).context("read owned VMM cgroup"),
    };

    ensure!(
        bytes.len() <= 4096,
        "instance cgroup process list exceeds its limit"
    );
    bytes
        .split_whitespace()
        .map(|pid| pid.parse().context("invalid VMM cgroup member"))
        .collect()
}

/// Compares filesystem identity rather than trusting a path visible from another mount namespace.
fn same_file(first: &fs::Metadata, second: &fs::Metadata) -> bool {
    first.dev() == second.dev() && first.ino() == second.ino()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Boot and start-time mismatches never grant ownership of a live unrelated process.
    #[test]
    fn firecracker_process_rejects_another_boot_and_reused_pid() {
        let current = Process::myself().expect("open test process");
        let stat = current.stat().expect("read test process start time");
        let host_boot_id = Uuid::new_v4();
        let saved = RuntimeProcessIdentity {
            pid: std::process::id(),
            start_time_ticks: stat.starttime,
            host_boot_id: Uuid::new_v4(),
        };
        let jail = Path::new("/unrelated-jail");
        let cgroup = Path::new("/unrelated-cgroup");

        assert!(
            OwnedProcess::open(saved, host_boot_id, 0, jail, cgroup)
                .expect("old host boot is absent")
                .is_none()
        );

        let reused = RuntimeProcessIdentity {
            host_boot_id,
            start_time_ticks: stat.starttime + 1,
            ..saved
        };

        assert!(
            OwnedProcess::open(reused, host_boot_id, 0, jail, cgroup)
                .expect("reused PID does not identify the saved process")
                .is_none()
        );
        assert!(
            current.is_alive(),
            "ownership check terminated an unrelated process"
        );
    }
}
