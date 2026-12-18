use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, ensure};
use nix::mount::{MsFlags, mount};
use rustix::fs::{AtFlags, Mode, OFlags};

use crate::model::{Configuration, Filesystem};

struct Device {
    path: PathBuf,
    number: u64,
    filesystem: Filesystem,
}

struct Mount {
    target: String,
    device: String,
    filesystem: String,
    options: String,
}

#[cfg(test)]
mod tests;

/// Check disk identities and GPU drivers before committing the guest configuration.
pub(super) fn preflight(configuration: &Configuration) -> Result<()> {
    gpu_devices(configuration.gpu_count)?;
    let (application, attachments) = devices(configuration)?;
    existing_device_mount(&application, "/workload", false)?;

    for (attachment, device) in attachments {
        existing_device_mount(
            &device,
            &format!("/workload{}", attachment.target),
            attachment.read_only,
        )?;
    }

    Ok(())
}

/// Rechecks mounted disks without rewriting secrets or limits while the application is
/// running.
pub(super) fn verify(configuration: &Configuration) -> Result<()> {
    let (application, attachments) = devices(configuration)?;
    ensure!(
        existing_device_mount(&application, "/workload", false)?,
        "guest application disk is no longer mounted"
    );

    for (attachment, device) in attachments {
        ensure!(
            existing_device_mount(
                &device,
                &format!("/workload{}", attachment.target),
                attachment.read_only,
            )?,
            "guest persistent disk is no longer mounted"
        );
    }

    Ok(())
}

/// Resolves every requested disk before mounting anything, then prepares protected
/// application paths.
pub(super) fn configure(configuration: &Configuration) -> Result<()> {
    let (application, mut attachments) = devices(configuration)?;
    attachments.sort_by_key(|(attachment, _)| Path::new(&attachment.target).components().count());

    mount_device(&application, "/workload", false)?;

    for (attachment, device) in attachments {
        let relative = attachment.target.trim_start_matches('/');
        let _directory = directory(relative)?;
        mount_device(
            &device,
            &format!("/workload/{}", relative),
            attachment.read_only,
        )?;
        if let Some(ownership) = attachment.ownership {
            apply_volume_owner(relative, ownership, attachment.read_only)?;
        }
    }

    pseudo_filesystems(configuration.limits.memory_bytes)?;

    for device in gpu_devices(configuration.gpu_count)? {
        let relative = format!("dev/{device}");
        let target = target_file(&relative)?;
        let source = Path::new("/dev").join(device);

        // These are private guest nodes. Give the workload user access without
        // requiring a host GPU group or granting access to the rest of devtmpfs.
        std::os::unix::fs::chown(&source, Some(configuration.uid), Some(configuration.gid))?;
        bind_file(
            &source,
            &target,
            &format!("/workload/{relative}"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        )?;
    }

    write_dns(configuration)?;
    project_secrets(configuration)?;

    if configuration.sandbox.is_some() {
        let target = target_file("mantissa-sandbox-init")?;
        bind_file(
            Path::new("/mantissa-sandbox-init"),
            &target,
            "/workload/mantissa-sandbox-init",
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV,
        )?;
    }

    Ok(())
}

/// Select only compute devices created by the guest drivers. PCI addresses
/// change at boot, so the guest uses its own device names and checks the count.
fn gpu_devices(count: u32) -> Result<Vec<String>> {
    if count == 0 {
        return Ok(Vec::new());
    }

    let dev = Path::new("/dev");
    let devices = gpu_device_names(Path::new("/sys/bus/pci/devices"), dev, count)?;
    for name in &devices {
        let node = fs::symlink_metadata(dev.join(name))?;
        ensure!(
            node.file_type().is_char_device(),
            "invalid guest GPU device {name}"
        );
    }

    Ok(devices)
}

/// Identify the compute nodes belonging to the attached cards. NVIDIA
/// exposes a shared control device and DRM names each card's render node.
fn gpu_device_names(pci: &Path, dev: &Path, count: u32) -> Result<Vec<String>> {
    let mut devices = Vec::new();
    let mut nvidia = 0;
    let mut detected = 0;
    for entry in fs::read_dir(pci)? {
        let device = entry?.path();
        if !fs::read_to_string(device.join("class"))?.starts_with("0x03") {
            continue;
        }

        let driver =
            fs::read_link(device.join("driver")).context("assigned GPU has no guest driver")?;
        if driver.ends_with("nvidia") {
            nvidia += 1;
        } else {
            let render = numbered_devices(&device.join("drm"), "renderD")?;
            ensure!(render.len() == 1, "assigned GPU needs a DRM render device");
            devices.push(format!("dri/{}", render[0]));
        }

        detected += 1;
    }

    ensure!(
        detected == count,
        "guest detected {detected} of {count} assigned GPUs"
    );

    if !devices.is_empty() && dev.join("kfd").try_exists()? {
        devices.push("kfd".into());
    }

    if nvidia > 0 {
        let cards = numbered_devices(dev, "nvidia")?;
        ensure!(cards.len() == nvidia, "missing NVIDIA guest GPU devices");
        devices.extend(cards);
        devices.push("nvidiactl".into());

        if dev.join("nvidia-uvm").try_exists()? {
            devices.push("nvidia-uvm".into());
        }
    }

    Ok(devices)
}

/// Match numbered GPU nodes without including control files or display outputs.
fn numbered_devices(directory: &Path, prefix: &str) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(directory)? {
        let name = entry?.file_name();
        if let Some(name) = name.to_str()
            && let Some(number) = name.strip_prefix(prefix)
            && !number.is_empty()
            && number.bytes().all(|byte| byte.is_ascii_digit())
        {
            names.push(name.to_owned());
        }
    }

    Ok(names)
}

/// Updates the mounted root once while keeping every child inode and read-only drive intact.
fn apply_volume_owner(
    relative: &str,
    owner: crate::model::MountOwnership,
    read_only: bool,
) -> Result<()> {
    let directory = directory(relative)?;
    let file = rustix::fs::openat(
        &directory,
        ".",
        OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let current = rustix::fs::fstat(&file)?;
    let needs_owner = current.st_uid != owner.uid || current.st_gid != owner.gid;
    let needs_mode = current.st_mode & 0o7777 != owner.mode;

    if !needs_owner && !needs_mode {
        return Ok(());
    }

    ensure!(
        !read_only,
        "read-only guest volume requires matching root ownership"
    );
    if needs_owner {
        rustix::fs::fchown(
            &file,
            Some(rustix::fs::Uid::from_raw(owner.uid)),
            Some(rustix::fs::Gid::from_raw(owner.gid)),
        )?;
    }
    rustix::fs::fchmod(&file, Mode::from_raw_mode(owner.mode))?;

    Ok(())
}

/// Reads the guest device list once so selecting attachments does not depend on Linux
/// disk order.
fn devices(
    configuration: &Configuration,
) -> Result<(Device, Vec<(&crate::model::BlockMount, Device)>)> {
    let mut paths = HashMap::<String, Vec<PathBuf>>::new();

    for entry in fs::read_dir("/sys/block")? {
        let entry = entry?;
        let Ok(serial) = fs::read_to_string(entry.path().join("serial")) else {
            continue;
        };
        let id = serial.trim().to_owned();
        if id.is_empty() {
            continue;
        }

        // Firecracker truncates serials to 20 bytes. Filesystem UUIDs distinguish
        // backing files whose host metadata produces the same visible prefix.
        paths
            .entry(id)
            .or_default()
            .push(Path::new("/dev").join(entry.file_name()));
    }

    let application = device(
        &paths,
        &configuration.application.serial,
        Filesystem::Ext4,
        &configuration.application.filesystem_uuid,
    )?;
    let attachments = configuration
        .mounts
        .iter()
        .map(|attachment| {
            Ok((
                attachment,
                device(
                    &paths,
                    &attachment.serial,
                    attachment.filesystem,
                    &attachment.filesystem_uuid,
                )?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;

    Ok((application, attachments))
}

/// Selects the unique serial and filesystem UUID pair before trusting a drive's Linux
/// name.
fn device(
    paths: &HashMap<String, Vec<PathBuf>>,
    id: &str,
    filesystem: Filesystem,
    expected_uuid: &str,
) -> Result<Device> {
    let candidates = paths
        .get(id)
        .with_context(|| format!("guest drive serial {id} was not found"))?;
    let expected = uuid::Uuid::parse_str(expected_uuid)?;
    let mut selected = None;

    for path in candidates {
        let metadata = fs::metadata(path)?;
        ensure!(
            metadata.file_type().is_block_device(),
            "guest drive is not a block device"
        );
        if filesystem_uuid(path, filesystem)? != Some(expected) {
            continue;
        }

        ensure!(
            selected.is_none(),
            "ambiguous guest drive serial and filesystem UUID"
        );
        selected = Some(Device {
            path: path.clone(),
            number: metadata.rdev(),
            filesystem,
        });
    }

    selected.with_context(|| {
        format!("guest drive {id} filesystem UUID does not match its configuration")
    })
}

/// Reads the UUID without mounting or modifying a disk. A different filesystem returns
/// no identity so another disk with the same truncated serial can still be checked.
pub fn filesystem_uuid(path: &Path, filesystem: Filesystem) -> Result<Option<uuid::Uuid>> {
    let mut file = File::open(path)?;
    let mut bytes = [0u8; 128];

    match filesystem {
        Filesystem::Ext4 => {
            file.seek(SeekFrom::Start(1024))?;
            file.read_exact(&mut bytes)?;
            if &bytes[56..58] != b"\x53\xef" {
                return Ok(None);
            }

            Ok(Some(uuid::Uuid::from_slice(&bytes[104..120])?))
        }
        Filesystem::Xfs => {
            file.read_exact(&mut bytes)?;
            if &bytes[..4] != b"XFSB" {
                return Ok(None);
            }

            Ok(Some(uuid::Uuid::from_slice(&bytes[32..48])?))
        }
    }
}

/// Mounts a verified disk or accepts only an existing mount with the same identity and
/// access flags.
fn mount_device(device: &Device, target: &str, read_only: bool) -> Result<()> {
    if existing_device_mount(device, target, read_only)? {
        return Ok(());
    }

    mount::<Path, str, str, str>(
        Some(&device.path),
        target,
        Some(filesystem_name(device.filesystem)),
        device_flags(read_only),
        None,
    )
    .with_context(|| format!("mount guest filesystem at {target}"))?;

    Ok(())
}

/// Verifies an existing target before a retry can reuse it or before initial setup
/// changes state.
fn existing_device_mount(device: &Device, target: &str, read_only: bool) -> Result<bool> {
    let Some(existing) = mounts()?.into_iter().find(|entry| entry.target == target) else {
        return Ok(false);
    };
    let number = format!(
        "{}:{}",
        libc::major(device.number),
        libc::minor(device.number)
    );
    ensure!(
        existing.device == number && existing.filesystem == filesystem_name(device.filesystem),
        "guest mount at {target} does not match its configured drive"
    );
    verify_options(&existing, device_flags(read_only))?;

    Ok(true)
}

/// Keeps the raw superblock check and kernel mount request on the same filesystem type.
fn filesystem_name(filesystem: Filesystem) -> &'static str {
    match filesystem {
        Filesystem::Ext4 => "ext4",
        Filesystem::Xfs => "xfs",
    }
}

/// Prevents persistent disks from granting device or set-user-ID privileges to
/// applications.
fn device_flags(read_only: bool) -> MsFlags {
    let flags = MsFlags::MS_NOSUID | MsFlags::MS_NODEV;
    if read_only {
        flags | MsFlags::MS_RDONLY
    } else {
        flags
    }
}

/// Hides block devices, cgroup controls, and supervisor files from every application
/// user.
fn pseudo_filesystems(memory_bytes: u64) -> Result<()> {
    for (relative, kind, flags, options) in [
        ("proc", "proc", MsFlags::MS_RDONLY, String::new()),
        ("sys", "sysfs", MsFlags::MS_RDONLY, String::new()),
        ("dev", "tmpfs", MsFlags::empty(), "size=1m,mode=0755".into()),
        (
            "tmp",
            "tmpfs",
            MsFlags::empty(),
            format!("size={memory_bytes},mode=1777"),
        ),
        (
            "dev/shm",
            "tmpfs",
            MsFlags::empty(),
            format!("size={memory_bytes},mode=1777"),
        ),
        (
            "dev/pts",
            "devpts",
            MsFlags::empty(),
            "newinstance,mode=620,ptmxmode=666".into(),
        ),
    ] {
        let _directory = directory(relative)?;
        let target = format!("/workload/{relative}");
        let mut flags = flags | MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC;
        if kind != "devpts" {
            flags |= MsFlags::MS_NODEV;
        }
        mount_pseudo(&target, kind, flags, &options)?;
    }

    for name in ["null", "zero", "full", "random", "urandom", "tty"] {
        let relative = format!("dev/{name}");
        let target = target_file(&relative)?;
        bind_file(
            &Path::new("/dev").join(name),
            &target,
            &format!("/workload/{relative}"),
            MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        )?;
    }

    for (name, source) in [
        ("fd", "/proc/self/fd"),
        ("stdin", "/proc/self/fd/0"),
        ("stdout", "/proc/self/fd/1"),
        ("stderr", "/proc/self/fd/2"),
        ("ptmx", "pts/ptmx"),
    ] {
        let path = format!("/workload/dev/{name}");
        if let Ok(existing) = fs::read_link(&path) {
            ensure!(existing == Path::new(source), "guest device link mismatch");
        } else {
            std::os::unix::fs::symlink(source, path)?;
        }
    }

    Ok(())
}

/// Verifies an existing supervisor-created mount before an immutable configure retry can
/// reuse it.
fn mount_pseudo(target: &str, kind: &str, flags: MsFlags, options: &str) -> Result<()> {
    if let Some(existing) = mounts()?.into_iter().find(|entry| entry.target == target) {
        ensure!(
            existing.filesystem == kind,
            "guest system mount at {target} does not match its configuration"
        );
        verify_options(&existing, flags)?;

        return Ok(());
    }

    mount(Some(kind), target, Some(kind), flags, Some(options))
        .with_context(|| format!("mount guest system filesystem at {target}"))?;

    Ok(())
}

/// Opens each path component without following image-controlled symlinks into the
/// supervisor root.
fn directory(relative: &str) -> Result<OwnedFd> {
    let mut current: OwnedFd = File::open("/workload")?.into();

    for component in Path::new(relative).components() {
        let Component::Normal(component) = component else {
            anyhow::bail!("invalid guest system directory");
        };
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let opened = rustix::fs::openat(&current, component, flags, Mode::empty());

        current = match opened {
            Ok(directory) => directory,
            Err(rustix::io::Errno::NOENT) => {
                rustix::fs::mkdirat(&current, component, Mode::from_raw_mode(0o755))?;

                rustix::fs::openat(&current, component, flags, Mode::empty())?
            }
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("open guest system directory {relative}"));
            }
        };
    }

    Ok(current)
}

/// Opens a safe mount target without truncating an image file or following an image
/// symlink.
fn target_file(relative: &str) -> Result<OwnedFd> {
    let path = Path::new(relative);
    let parent = directory(path.parent().and_then(Path::to_str).unwrap_or(""))?;
    let name = path
        .file_name()
        .context("guest mount file requires a name")?;

    let opened = rustix::fs::openat(
        &parent,
        name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    );
    let file = match opened {
        Ok(file) => file,
        Err(rustix::io::Errno::NOENT) => rustix::fs::openat(
            &parent,
            name,
            OFlags::CREATE | OFlags::EXCL | OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )?,
        Err(error) => return Err(error.into()),
    };
    let mode = rustix::fs::fstat(&file)?.st_mode;
    ensure!(
        mode & libc::S_IFMT != libc::S_IFLNK && mode & libc::S_IFMT != libc::S_IFDIR,
        "guest mount target is not a file"
    );

    Ok(file)
}

/// Bind a trusted file or assigned device while preserving its mount restrictions on retry.
fn bind_file(source: &Path, target: &OwnedFd, name: &str, flags: MsFlags) -> Result<()> {
    if let Some(existing) = mounts()?.into_iter().find(|entry| entry.target == name) {
        let source = fs::metadata(source)?;
        let actual = fs::metadata(name)?;
        ensure!(
            actual.dev() == source.dev() && actual.ino() == source.ino(),
            "guest file mount at {name} does not match its source"
        );
        verify_options(&existing, flags)?;

        return Ok(());
    }

    let target = format!("/proc/self/fd/{}", target.as_raw_fd());
    mount::<Path, str, str, str>(Some(source), &target, None, MsFlags::MS_BIND, None)?;
    let flags = flags | MsFlags::MS_BIND | MsFlags::MS_REMOUNT;

    mount::<str, str, str, str>(None, name, None, flags, None)?;

    Ok(())
}

/// Stores plaintext only in supervisor tmpfs and mounts the selected bytes read-only into
/// the image.
fn project_secrets(configuration: &Configuration) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    fs::create_dir_all("/run/mantissa-secrets")?;

    for (index, secret) in configuration.secrets.iter().enumerate() {
        let source = Path::new("/run/mantissa-secrets").join(index.to_string());
        {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .custom_flags(libc::O_NOFOLLOW)
                .mode(0o600)
                .open(&source)?;
            file.write_all(&secret.bytes)?;
            rustix::fs::fchown(
                &file,
                Some(rustix::fs::Uid::from_raw(secret.uid)),
                Some(rustix::fs::Gid::from_raw(secret.gid)),
            )?;
            rustix::fs::fchmod(&file, Mode::from_raw_mode(secret.mode))?;
        }

        let relative = secret.target.trim_start_matches('/');
        let target = target_file(relative)?;
        ensure!(
            rustix::fs::fstat(&target)?.st_mode & libc::S_IFMT == libc::S_IFREG,
            "guest secret mount target must be a regular file"
        );

        let flags =
            MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC;
        bind_file(&source, &target, &format!("/workload/{relative}"), flags)?;
    }

    Ok(())
}

/// Replaces image resolver links beneath a safe directory without exposing the guest
/// control root.
fn write_dns(configuration: &Configuration) -> Result<()> {
    let parent = directory("etc")?;
    match rustix::fs::unlinkat(&parent, "resolv.conf", AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }

    let descriptor = rustix::fs::openat(
        &parent,
        "resolv.conf",
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::from_raw_mode(0o644),
    )?;
    let mut file = File::from(descriptor);

    for address in &configuration.dns_servers {
        writeln!(file, "nameserver {address}")?;
    }

    Ok(())
}

/// Flushes every application and persistent filesystem after all application descendants
/// are reaped.
pub(crate) fn sync_workload() -> Result<()> {
    for mount in mounts()? {
        if !Path::new(&mount.target).starts_with("/workload")
            || !matches!(mount.filesystem.as_str(), "ext4" | "xfs")
        {
            continue;
        }

        let file = File::open(&mount.target)?;
        ensure!(
            unsafe { libc::syncfs(file.as_raw_fd()) } == 0,
            "sync guest filesystem: {}",
            io::Error::last_os_error()
        );
    }

    Ok(())
}

/// Reads kernel mount identities so retries reject an unrelated filesystem at the
/// expected path.
fn mounts() -> Result<Vec<Mount>> {
    fs::read_to_string("/proc/self/mountinfo")?
        .lines()
        .map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let separator = fields
                .iter()
                .position(|field| *field == "-")
                .context("invalid guest mount record")?;
            ensure!(
                separator >= 6 && fields.len() > separator + 2,
                "truncated guest mount record"
            );

            Ok(Mount {
                target: unescape(fields[4])?,
                device: fields[2].into(),
                filesystem: fields[separator + 1].into(),
                options: fields[5].into(),
            })
        })
        .collect()
}

/// Decodes the kernel's octal escapes so spaces in mount targets retain their exact
/// identity.
fn unescape(value: &str) -> Result<String> {
    let mut bytes = Vec::with_capacity(value.len());
    let mut input = value.as_bytes().iter().copied();

    while let Some(byte) = input.next() {
        if byte == b'\\' {
            let digits = [input.next(), input.next(), input.next()];
            let mut decoded = 0u8;

            for digit in digits {
                let digit = digit.context("truncated guest mount escape")?;
                ensure!((b'0'..=b'7').contains(&digit), "invalid guest mount escape");
                decoded = decoded
                    .checked_mul(8)
                    .and_then(|value| value.checked_add(digit - b'0'))
                    .context("guest mount escape overflow")?;
            }

            bytes.push(decoded);
        } else {
            bytes.push(byte);
        }
    }

    Ok(String::from_utf8(bytes)?)
}

/// Requires the same access and privilege flags before a configuration retry can reuse a
/// mount.
fn verify_options(mount: &Mount, flags: MsFlags) -> Result<()> {
    for (name, flag) in [
        ("ro", MsFlags::MS_RDONLY),
        ("nosuid", MsFlags::MS_NOSUID),
        ("nodev", MsFlags::MS_NODEV),
        ("noexec", MsFlags::MS_NOEXEC),
    ] {
        ensure!(
            mount.options.split(',').any(|option| option == name) == flags.contains(flag),
            "guest mount at {} has unexpected {name} flags",
            mount.target
        );
    }

    Ok(())
}
