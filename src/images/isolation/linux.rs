use std::os::fd::AsRawFd;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::mount::{MntFlags, MsFlags, mount, umount2};
use nix::sched::{CloneFlags, unshare};
use nix::sys::prctl;
use nix::sys::statvfs::statvfs;
use nix::sys::wait::{WaitStatus, waitpid};
use nix::unistd::{ForkResult, Pid, fork, pipe2, pivot_root, read, setsid};
use rustix::thread::{self, CapabilitySet, CapabilitySets};

use super::IsolationPaths;

/// Forks a worker whose PID namespace ends with the preparation stage and all of its descendants.
pub(super) fn enter(paths: &IsolationPaths) -> Result<Option<u8>> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "image preparation requires root ownership preservation"
    );

    // This entry point runs before Tokio. No inherited descriptor may retain access to the host.
    let closed = unsafe { libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 0u32) };
    ensure!(
        closed == 0,
        "close inherited worker descriptors: {}",
        std::io::Error::last_os_error()
    );

    setsid().context("create image worker session")?;
    prctl::set_no_new_privs().context("prevent image worker privilege gains")?;
    unshare(CloneFlags::CLONE_NEWPID).context("create image worker PID namespace")?;

    let (parent_alive, lifetime) = pipe2(OFlag::O_CLOEXEC | OFlag::O_NONBLOCK)
        .context("track image worker parent lifetime")?;

    // The fresh Mantissa process has not started any threads, so Rust may also run in the child.
    match unsafe { fork() }.context("start image worker PID namespace")? {
        ForkResult::Parent { child } => {
            drop(parent_alive);
            let code = wait_child(child)?;
            drop(lifetime);

            Ok(Some(code))
        }
        ForkResult::Child => {
            drop(lifetime);
            prctl::set_pdeathsig(nix::sys::signal::Signal::SIGKILL)
                .context("terminate image worker when its parent exits")?;

            // Its parent lives outside this PID namespace, so getppid cannot detect this race.
            // EOF proves the parent died before the kernel's parent-death signal was installed.
            let alive = read(parent_alive.as_raw_fd(), &mut [0u8]);
            ensure!(
                alive == Err(Errno::EAGAIN),
                "image worker parent has exited"
            );
            drop(parent_alive);

            prepare_filesystem(paths)?;
            restrict_capabilities()?;

            Ok(None)
        }
    }
}

/// Preserves the stage's exit reason after the kernel has killed and reaped remaining descendants.
fn wait_child(child: Pid) -> Result<u8> {
    loop {
        match waitpid(child, None) {
            Ok(WaitStatus::Exited(_, code)) => return Ok(code as u8),
            Ok(WaitStatus::Signaled(_, signal, _)) => return Ok(128 + signal as u8),
            Err(Errno::EINTR) => continue,
            Err(error) => return Err(error).context("wait for image worker PID namespace"),
            _ => {}
        }
    }
}

/// Exposes only tools and job directories, then detaches the host root before image parsing.
fn prepare_filesystem(paths: &IsolationPaths) -> Result<()> {
    unshare(
        CloneFlags::CLONE_NEWNS
            | CloneFlags::CLONE_NEWNET
            | CloneFlags::CLONE_NEWIPC
            | CloneFlags::CLONE_NEWUTS
            | CloneFlags::CLONE_NEWCGROUP,
    )
    .context("create image worker namespaces")?;
    mount::<str, str, str, str>(None, "/", None, MsFlags::MS_REC | MsFlags::MS_PRIVATE, None)
        .context("prevent worker mounts from propagating to the host")?;

    let root = paths
        .output
        .parent()
        .context("image worker output requires a parent directory")?
        .join("worker-root");
    std::fs::create_dir_all(&root).context("create image worker root mountpoint")?;
    let restricted = MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    mount(
        Some("tmpfs"),
        &root,
        Some("tmpfs"),
        restricted,
        Some("size=16m,mode=0755"),
    )
    .context("mount image worker root")?;

    for directory in ["etc", "tools", "proc", "dev", "tmp", "old-root"] {
        std::fs::create_dir(root.join(directory))?;
    }

    let read_only = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV;

    for directory in ["/usr", "/lib", "/lib64"] {
        if Path::new(directory).exists() {
            bind(Path::new(directory), &root.join(&directory[1..]), read_only)?;
        }
    }

    for path in ["/etc/ld.so.cache", "/etc/mke2fs.conf"] {
        if Path::new(path).exists() {
            bind(
                Path::new(path),
                &root.join(&path[1..]),
                read_only | MsFlags::MS_NOEXEC,
            )?;
        }
    }

    bind(&paths.umoci, &root.join("tools/umoci"), read_only)?;
    bind(&paths.mke2fs, &root.join("tools/mke2fs"), read_only)?;
    bind(
        &paths.input,
        &root.join("input"),
        restricted | MsFlags::MS_RDONLY,
    )?;
    bind(&paths.output, &root.join("output"), restricted)?;

    if let Some(base) = &paths.base {
        bind(base, &root.join("base"), restricted | MsFlags::MS_RDONLY)?;
    }

    for device in ["null", "zero", "full", "random", "urandom", "tty"] {
        bind(
            &Path::new("/dev").join(device),
            &root.join("dev").join(device),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        )?;
    }

    for (source, target) in [
        ("/proc/self/fd", "dev/fd"),
        ("/proc/self/fd/0", "dev/stdin"),
        ("/proc/self/fd/1", "dev/stdout"),
        ("/proc/self/fd/2", "dev/stderr"),
        ("usr/bin", "bin"),
        ("usr/sbin", "sbin"),
    ] {
        std::os::unix::fs::symlink(source, root.join(target))?;
    }

    mount(
        Some("tmpfs"),
        &root.join("tmp"),
        Some("tmpfs"),
        restricted,
        Some("mode=1777"),
    )
    .context("mount image worker temporary directory")?;
    mount::<str, Path, str, str>(
        Some("proc"),
        &root.join("proc"),
        Some("proc"),
        restricted | MsFlags::MS_RDONLY,
        None,
    )
    .context("mount image worker process view")?;

    std::env::set_current_dir(&root)?;
    pivot_root(".", "old-root").context("replace image worker host root")?;
    std::env::set_current_dir("/")?;
    umount2("/old-root", MntFlags::MNT_DETACH).context("detach image worker host root")?;
    std::fs::remove_dir("/old-root")?;

    mount::<str, str, str, str>(
        None,
        "/",
        None,
        restricted | MsFlags::MS_RDONLY | MsFlags::MS_REMOUNT,
        None,
    )
    .context("make image worker root read-only")?;
    std::env::set_current_dir("/output")?;

    Ok(())
}

/// Restricts each bind without copying host submounts that could remain writable or expose devices.
fn bind(source: &Path, target: &Path, mut flags: MsFlags) -> Result<()> {
    let metadata = std::fs::metadata(source)
        .with_context(|| format!("inspect image worker bind {}", source.display()))?;
    if metadata.is_dir() {
        std::fs::create_dir(target)?;
    } else {
        std::fs::File::create(target)?;
    }

    // Retain host restrictions when binding a tool from a filesystem that forbids execution.
    let retained = MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
    flags |= MsFlags::from_bits_truncate(statvfs(source)?.flags().bits()) & retained;
    mount::<Path, Path, str, str>(Some(source), target, None, MsFlags::MS_BIND, None)
        .with_context(|| format!("bind image worker path {}", source.display()))?;
    mount::<str, Path, str, str>(
        None,
        target,
        None,
        flags | MsFlags::MS_BIND | MsFlags::MS_REMOUNT,
        None,
    )
    .with_context(|| format!("restrict image worker path {}", source.display()))?;

    Ok(())
}

/// Keeps only ownership and file capability operations needed to preserve the source image.
fn restrict_capabilities() -> Result<()> {
    let allowed = CapabilitySet::CHOWN
        | CapabilitySet::DAC_OVERRIDE
        | CapabilitySet::FOWNER
        | CapabilitySet::FSETID
        | CapabilitySet::SETFCAP;

    for number in 0..64 {
        let capability = CapabilitySet::from_bits_retain(1u64 << number);
        if allowed.contains(capability) {
            continue;
        }

        match thread::capability_is_in_bounding_set(capability) {
            Ok(true) => thread::remove_capability_from_bounding_set(capability)
                .context("reduce image worker capability bounding set")?,
            Ok(false) => {}
            Err(rustix::io::Errno::INVAL) => break,
            Err(error) => return Err(error).context("read image worker capability bounding set"),
        }
    }

    thread::clear_ambient_capability_set().context("clear image worker ambient capabilities")?;
    thread::set_capabilities(
        None,
        CapabilitySets {
            effective: allowed,
            permitted: allowed,
            inheritable: CapabilitySet::empty(),
        },
    )
    .context("restrict image worker capabilities")?;
    prctl::set_dumpable(false).context("disable image worker core dumps")?;

    Ok(())
}
