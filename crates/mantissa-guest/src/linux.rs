use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use futures::TryStreamExt;
use rtnetlink::LinkUnspec;
use rtnetlink::packet_route::link::LinkAttribute;

use crate::model::{Configuration, Network};

/// Rejects invalid workload settings before filesystem or network setup can begin.
pub(crate) fn validate(configuration: &Configuration) -> Result<()> {
    validate_command(&configuration.command)?;
    ensure!(
        configuration.directory.starts_with('/') && !configuration.directory.contains('\0'),
        "guest working directory must be absolute"
    );
    ensure!(
        configuration.environment.len() <= 256
            && configuration.networks.len() <= 32
            && configuration.dns_servers.len() <= 8,
        "guest configuration exceeds supported limits"
    );

    let mut names = HashSet::new();
    let mut bytes = 0;
    for (name, value) in &configuration.environment {
        ensure!(
            !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0'),
            "invalid guest environment variable"
        );
        ensure!(names.insert(name), "duplicate guest environment variable");
        bytes += name.len() + value.len();
    }

    ensure!(bytes <= 128 * 1024, "guest environment exceeds 128 KiB");

    let mut addresses = HashSet::new();
    let mut mtus = HashMap::new();
    for network in &configuration.networks {
        ensure!(
            network.mac[0] & 1 == 0 && network.mac != [0; 6],
            "guest network needs a unicast MAC"
        );
        ensure!(
            network.prefix <= if network.address.is_ipv4() { 32 } else { 128 },
            "invalid guest network prefix"
        );
        let minimum_mtu = if network.address.is_ipv4() { 68 } else { 1280 };
        ensure!(
            (minimum_mtu..=65535).contains(&network.mtu),
            "guest network MTU is out of range"
        );
        ensure!(
            addresses.insert(network.address),
            "duplicate guest network address"
        );
        if let Some(previous) = mtus.insert(network.mac, network.mtu) {
            ensure!(
                previous == network.mtu,
                "guest interface has conflicting MTUs"
            );
        }
    }

    Ok(())
}

/// Bounds command arguments and rejects strings Linux cannot pass to execve.
pub(crate) fn validate_command(command: &[String]) -> Result<()> {
    ensure!(
        !command.is_empty() && !command[0].is_empty(),
        "guest command is empty"
    );
    ensure!(
        command.len() <= 1024 && command.iter().map(String::len).sum::<usize>() <= 128 * 1024,
        "guest command exceeds supported limits"
    );
    ensure!(
        command.iter().all(|value| !value.contains('\0')),
        "guest command contains a NUL byte"
    );

    Ok(())
}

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

/// Mounts the guest filesystems and device paths needed by init and its workload.
pub(crate) fn initialize() -> Result<()> {
    for (target, source, kind) in [
        ("/proc", "proc", "proc"),
        ("/sys", "sysfs", "sysfs"),
        ("/dev", "devtmpfs", "devtmpfs"),
        ("/run", "tmpfs", "tmpfs"),
        ("/tmp", "tmpfs", "tmpfs"),
    ] {
        fs::create_dir_all(target)?;
        mount(source, target, kind, libc::MS_NOSUID, "")?;
    }

    for (target, kind, options, flags) in [
        (
            "/dev/shm",
            "tmpfs",
            "mode=1777",
            libc::MS_NOSUID | libc::MS_NODEV,
        ),
        (
            "/dev/pts",
            "devpts",
            "mode=620,ptmxmode=666",
            libc::MS_NOSUID | libc::MS_NOEXEC,
        ),
    ] {
        fs::create_dir_all(target)?;
        mount(kind, target, kind, flags, options)?;
    }

    for (name, target) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
    ] {
        std::os::unix::fs::symlink(target, format!("/dev/{name}"))?;
    }

    fs::create_dir_all("/sys/fs/cgroup")?;
    mount(
        "cgroup2",
        "/sys/fs/cgroup",
        "cgroup2",
        libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        "",
    )?;

    fs::create_dir_all("/workload")?;

    Ok(())
}

/// Prepares the workload disk and guest links before start can launch a process.
/// MAC lookup keeps network configuration independent of Linux interface names.
pub(crate) async fn configure(configuration: &Configuration) -> Result<()> {
    for (source, target, kind, flags) in [
        ("/dev/vda", "/workload", "ext4", libc::MS_NODEV),
        (
            "proc",
            "/workload/proc",
            "proc",
            libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        ),
        (
            "sysfs",
            "/workload/sys",
            "sysfs",
            libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
        ),
        ("/dev", "/workload/dev", "", libc::MS_BIND | libc::MS_REC),
    ] {
        if !is_mount_point(Path::new(target))? {
            workload_directory(target)?;
            mount(source, target, kind, flags, "")?;
        }
    }

    workload_directory("/workload/etc")?;
    write_dns(configuration)?;

    let (connection, handle, _) = rtnetlink::new_connection()?;
    let _connection = tokio_util::task::AbortOnDropHandle::new(tokio::spawn(connection));

    configure_links(&handle, &configuration.networks).await
}

/// Rejects image symlinks at system mount points so setup cannot mount over the
/// controller's own proc, sys, or dev filesystems through an absolute link.
fn workload_directory(path: &str) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => ensure!(
            metadata.is_dir(),
            "guest system directory is not a directory: {path}"
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::create_dir(path)?,
        Err(error) => return Err(error.into()),
    }

    Ok(())
}

/// Applies assigned addresses and MTUs through netlink without guest command utilities.
async fn configure_links(handle: &rtnetlink::Handle, networks: &[Network]) -> Result<()> {
    let mut links = handle.link().get().execute();
    let mut indices = Vec::new();
    while let Some(link) = links.try_next().await? {
        let mac = link
            .attributes
            .iter()
            .find_map(|attribute| match attribute {
                LinkAttribute::Address(bytes) => Some(bytes.clone()),
                _ => None,
            });
        let loopback = link
            .attributes
            .iter()
            .any(|attribute| matches!(attribute, LinkAttribute::IfName(name) if name == "lo"));
        indices.push((link.header.index, mac, loopback));
    }

    for (index, _, loopback) in &indices {
        if *loopback {
            handle
                .link()
                .set(LinkUnspec::new_with_index(*index).up().build())
                .execute()
                .await?;
        }
    }

    for network in networks {
        let index = indices
            .iter()
            .find(|(_, mac, _)| mac.as_deref() == Some(network.mac.as_slice()))
            .map(|(index, _, _)| *index)
            .context("guest network MAC was not found")?;

        handle
            .link()
            .set(
                LinkUnspec::new_with_index(index)
                    .mtu(network.mtu)
                    .up()
                    .build(),
            )
            .execute()
            .await?;

        let mut address = handle
            .address()
            .add(index, network.address, network.prefix)
            .replace();
        if network.address.is_ipv6() {
            // Mantissa owns address allocation. Skipping duplicate detection makes
            // the assigned IPv6 address usable before configure reports readiness.
            address.message_mut().header.flags |=
                rtnetlink::packet_route::address::AddressHeaderFlags::Nodad;
        }
        address.execute().await?;
    }

    Ok(())
}

/// Flushes workload filesystem writes before the host can tear down the stopped VM.
pub(crate) fn sync_workload() -> Result<()> {
    let root = fs::File::open("/workload")?;

    ensure!(
        unsafe { libc::syncfs(root.as_raw_fd()) } == 0,
        "sync workload filesystem: {}",
        io::Error::last_os_error()
    );

    Ok(())
}

/// Replaces the image's resolver file without following links outside the workload root.
fn write_dns(configuration: &Configuration) -> Result<()> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }

    let root = fs::File::open("/workload")?;
    let path = c"etc";

    // RESOLVE_IN_ROOT interprets absolute image symlinks within /workload.
    // RESOLVE_NO_MAGICLINKS excludes proc-style links that can bypass that root.
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: 0x10 | 0x02,
    };
    let raw = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            path.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    };
    ensure!(
        raw >= 0,
        "open guest etc directory: {}",
        io::Error::last_os_error()
    );
    let directory = unsafe { fs::File::from_raw_fd(raw as i32) };

    let name = c"resolv.conf";
    let removed = unsafe { libc::unlinkat(directory.as_raw_fd(), name.as_ptr(), 0) };
    ensure!(
        removed == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT),
        "replace image resolv.conf: {}",
        io::Error::last_os_error()
    );

    let raw = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            0o644,
        )
    };
    ensure!(
        raw >= 0,
        "create guest resolv.conf: {}",
        io::Error::last_os_error()
    );

    let mut file = unsafe { fs::File::from_raw_fd(raw) };
    for address in &configuration.dns_servers {
        writeln!(file, "nameserver {address}")?;
    }

    Ok(())
}

/// Enters the workload root only in children, leaving PID 1 and its RPC server
/// outside the image filesystem for later inspect, logs, stop, and exec calls.
pub(crate) fn prepare_child(
    command: &mut Command,
    configuration: &Configuration,
    guest: bool,
) -> Result<()> {
    let directory = CString::new(configuration.directory.as_str())?;
    let uid = configuration.uid;
    let gid = configuration.gid;

    // This closure runs between fork and exec, so it must avoid allocation and
    // Rust runtime calls. All strings and settings are prepared in the parent.
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }

            if !guest {
                return Ok(());
            }

            if libc::chroot(c"/workload".as_ptr()) != 0
                || libc::chdir(directory.as_ptr()) != 0
                || libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(gid) != 0
                || libc::setuid(uid) != 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(())
        });
    }

    Ok(())
}

/// Mounts a guest filesystem and identifies the target when startup cannot proceed.
fn mount(source: &str, target: &str, kind: &str, flags: libc::c_ulong, data: &str) -> Result<()> {
    let source = CString::new(source)?;
    let target = CString::new(target)?;
    let kind = CString::new(kind)?;
    let data = CString::new(data)?;

    let result = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            kind.as_ptr(),
            flags,
            data.as_ptr().cast(),
        )
    };
    ensure!(
        result == 0,
        "mount {}: {}",
        target.to_string_lossy(),
        io::Error::last_os_error()
    );

    Ok(())
}

/// Checks recorded mounts so retries do not mistake image directories for completed setup.
fn is_mount_point(path: &Path) -> Result<bool> {
    let name = path.to_str().context("non-UTF8 guest mount path")?;

    Ok(fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .any(|line| line.split_whitespace().nth(4) == Some(name)))
}
