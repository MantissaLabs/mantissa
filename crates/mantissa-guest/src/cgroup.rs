use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, ensure};
use tokio::io::{Interest, unix::AsyncFd};

const APPLICATION: &str = "/sys/fs/cgroup/application";

/// Reads usage from a specific cgroup so VM memory allocation never stands in for
/// application memory usage.
pub fn cgroup_usage(group: &Path) -> Result<crate::model::Usage> {
    let cpu = fs::read_to_string(group.join("cpu.stat"))?;
    let micros = cpu
        .lines()
        .find_map(|line| line.strip_prefix("usage_usec "))
        .context("cgroup CPU usage is unavailable")?
        .parse::<u64>()?;
    let memory = fs::read_to_string(group.join("memory.current"))?;
    let sampled_at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;

    Ok(crate::model::Usage {
        sampled_at_unix_ms: sampled_at.as_millis().try_into()?,
        cpu_usage_nanos: micros
            .checked_mul(1_000)
            .context("cgroup CPU usage exceeds the sample range")?,
        memory_current_bytes: memory.trim().parse()?,
    })
}

/// Samples the guest's application hierarchy, where PID 1 never runs.
pub(crate) fn application_usage() -> Result<crate::model::Usage> {
    cgroup_usage(Path::new(APPLICATION))
}

/// Enables controllers before creating leaves, keeping supervisor tasks outside
/// application accounting.
pub(crate) fn configure(limits: &crate::model::Limits) -> Result<()> {
    fs::write(
        "/sys/fs/cgroup/cgroup.subtree_control",
        "+cpu +memory +pids",
    )
    .context("enable guest application controllers")?;
    fs::create_dir_all(APPLICATION)?;

    for (name, value) in [
        ("cpu.max", format!("{} 1000000", limits.cpu_millis * 1000)),
        ("memory.max", limits.memory_bytes.to_string()),
        ("memory.swap.max", "0".into()),
        ("memory.oom.group", "1".into()),
        ("pids.max", limits.processes.to_string()),
        ("cgroup.subtree_control", "+cpu +memory +pids".into()),
    ] {
        if name == "memory.swap.max" && !std::path::Path::new(APPLICATION).join(name).exists() {
            continue;
        }

        fs::write(format!("{APPLICATION}/{name}"), value)
            .with_context(|| format!("set guest application {name}"))?;
    }

    fs::create_dir_all(format!("{APPLICATION}/main"))?;
    ensure!(
        fs::read_to_string(format!("{APPLICATION}/cgroup.procs"))?
            .trim()
            .is_empty(),
        "guest application controller contains supervisor tasks"
    );

    Ok(())
}

/// Installs the application's main-process membership before it can fork or enter its
/// root.
pub(crate) fn prepare_main(command: &mut Command) -> Result<()> {
    prepare_membership(command, &format!("{APPLICATION}/main/cgroup.procs"))
}

/// Captures the membership descriptor before fork and performs only a kernel write in the
/// child.
fn prepare_membership(command: &mut Command, path: &str) -> Result<()> {
    let processes = fs::OpenOptions::new().write(true).open(path)?;

    // The callback owns this descriptor until spawn. Exec closes the child's copy.
    unsafe {
        command.pre_exec(move || {
            if libc::write(processes.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        });
    }

    Ok(())
}

/// Keeps exec descendants together even when they create another session or
/// process group. Its identity remains valid after the command leader exits.
pub(crate) struct ExecGroup {
    directory: PathBuf,
    kill: fs::File,
    events: AsyncFd<fs::File>,
}

impl ExecGroup {
    /// Allocates one guest-owned group before a child can execute or fork.
    pub(crate) fn create(id: u64) -> Result<Self> {
        let directory = PathBuf::from(format!("{APPLICATION}/exec-{id}"));
        fs::create_dir(&directory).context("create guest exec cgroup")?;

        let opened = (|| {
            let events = fs::File::open(directory.join("cgroup.events"))?;

            // The registration owns this FD until drop. Membership reads use
            // that same file and never replace or close its descriptor.
            let events = unsafe { AsyncFd::register_with_interest(events, Interest::PRIORITY)? };

            Ok(Self {
                kill: fs::OpenOptions::new()
                    .write(true)
                    .open(directory.join("cgroup.kill"))?,
                events,
                directory: directory.clone(),
            })
        })();
        if opened.is_err() {
            let _ = fs::remove_dir(directory);
        }

        opened
    }

    /// Moves the child before entering the image or dropping its credentials.
    /// Descendants inherit this membership without a parent-side migration race.
    pub(crate) fn prepare(&self, command: &mut Command) -> Result<()> {
        prepare_membership(
            command,
            &self.directory.join("cgroup.procs").to_string_lossy(),
        )
    }

    /// Kills every member, including children that fork or detach during cleanup.
    pub(crate) fn kill(&self) -> Result<()> {
        self.kill.write_all_at(b"1", 0)?;

        Ok(())
    }

    /// Checks kernel membership so exec capacity is retained until descendants exit.
    fn is_empty(&self) -> Result<bool> {
        let mut bytes = [0; 128];
        let count = self.events.get_ref().read_at(&mut bytes, 0)?;

        Ok(std::str::from_utf8(&bytes[..count])?
            .lines()
            .any(|line| line == "populated 0"))
    }

    /// Waits for the kernel's membership notification, which can arrive after
    /// SIGCHLD. Exec retains its capacity until every descendant has exited.
    pub(crate) async fn wait_empty(&self) -> Result<()> {
        loop {
            if self.is_empty()? {
                return Ok(());
            }

            let mut ready = self.events.ready(Interest::PRIORITY).await?;
            ready.clear_ready();
        }
    }
}

impl Drop for ExecGroup {
    /// Attempts termination on error paths before releasing the group's directory.
    fn drop(&mut self) {
        let _ = self.kill();
        let _ = fs::remove_dir(&self.directory);
    }
}
