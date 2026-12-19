//! Keep a private environment alive without depending on an image entrypoint.

use mantissa_sandbox_policy::{CHECK_READY, HOLD};
use nix::sys::signal::{SigSet, Signal};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::Pid;
use std::ffi::OsString;
use std::io;
use std::time::{Duration, Instant};

/// A fresh workload UUID links the startup probe to this particular workspace.
/// Both processes have already applied the sandbox policy.
pub(super) fn run(args: &[OsString]) -> io::Result<()> {
    let [action, id] = args else {
        return Err(io::Error::other("expected sandbox operation and ID"));
    };
    let id = id
        .to_str()
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| io::Error::other("invalid sandbox ID"))?;

    let marker = format!("/tmp/.mantissa-{id}");
    if action == CHECK_READY {
        return check_ready(&marker);
    }
    if action != HOLD {
        return Err(io::Error::other("unknown sandbox operation"));
    }

    let mut signals = SigSet::empty();
    signals.add(Signal::SIGTERM);
    signals.add(Signal::SIGINT);
    signals.add(Signal::SIGCHLD);
    signals.thread_block()?;

    // Creation also proves the image user can write to the workspace.
    std::fs::create_dir(marker)?;

    while signals.wait()? == Signal::SIGCHLD {
        // Docker can make the helper PID 1. Reap any orphaned children
        // without blocking the next shutdown signal.
        loop {
            match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::StillAlive) | Err(nix::errno::Errno::ECHILD) => break,
                Ok(_) | Err(nix::errno::Errno::EINTR) => continue,
                Err(error) => return Err(error.into()),
            }
        }
    }

    Ok(())
}

/// Consume the startup marker once, allowing exec to arrive before PID 1 runs.
fn check_ready(marker: &str) -> io::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);

    loop {
        match std::fs::remove_dir(marker) {
            Err(error) if error.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result,
        }
    }
}
