use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use anyhow::{Context, Result};
use tokio::io::{Interest, unix::AsyncFd};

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
        let directory = PathBuf::from(format!("/sys/fs/cgroup/exec-{id}"));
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
        let processes = fs::OpenOptions::new()
            .write(true)
            .open(self.directory.join("cgroup.procs"))?;

        // The callback owns the file so its descriptor cannot be reused before
        // spawn. Close-on-exec removes the child's copy after these callbacks run.
        unsafe {
            command.pre_exec(move || {
                if libc::write(processes.as_raw_fd(), c"0".as_ptr().cast(), 1) != 1 {
                    return Err(io::Error::last_os_error());
                }

                Ok(())
            });
        }

        Ok(())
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
