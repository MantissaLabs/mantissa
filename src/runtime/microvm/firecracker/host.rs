use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use nix::mount::{MsFlags, mount, umount};
use std::time::Duration;
use uuid::Uuid;

use crate::config::MicrovmRuntimeConfig;
use crate::images::PreparedBoot;
use crate::runtime::records::PreparedImage;
use crate::runtime::resources::RuntimeReservation;

pub(super) const CONSOLE_BYTES: u64 = 4 * 1024 * 1024;

/// Every path is derived from a validated runtime UUID and boot generation, never a workload name.
#[derive(Clone)]
pub(super) struct Paths {
    pub instance: PathBuf,
    pub jail_base: PathBuf,
    pub jail: PathBuf,
    pub root: PathBuf,
    pub cgroup: PathBuf,
    pub id: String,
}

pub(super) struct Tools {
    pub firecracker: File,
    pub jailer: File,
    pub digest: String,
    pub bytes: u64,
}

impl Paths {
    /// Keeps API and guest sockets below Linux's Unix socket path limit, including the vsock port.
    pub(super) fn new(
        config: &MicrovmRuntimeConfig,
        node_id: Uuid,
        handle: Uuid,
        generation: u64,
    ) -> Result<Self> {
        ensure!(
            !handle.is_nil() && generation != 0,
            "invalid microVM boot identity"
        );
        let id = format!("{handle}-{generation}");
        let jail_base = config.state_root.join("jailer");
        let jail = jail_base.join("firecracker").join(&id);
        let root = jail.join("root");
        let instance = config.state_root.join("instances").join(handle.to_string());
        let cgroup = cgroup_parent(node_id).join(&id);

        for socket in [
            root.join("api.sock"),
            root.join(format!("vsock_{}", mantissa_guest::PORT)),
        ] {
            ensure!(
                socket.as_os_str().as_encoded_bytes().len() < 108,
                "microVM state root makes control socket paths too long"
            );
        }

        Ok(Self {
            instance,
            jail_base,
            jail,
            root,
            cgroup,
            id,
        })
    }

    /// Gives recovery the exact owned directories before any jail resources are allocated.
    pub(super) fn owned_paths(&self) -> Vec<PathBuf> {
        vec![
            self.instance.clone(),
            self.jail.clone(),
            self.cgroup.clone(),
        ]
    }
}

impl Tools {
    /// Try creating a KVM VM and check the host's controllers and binaries
    /// before the daemon claims any resources for Firecracker.
    pub(super) fn check(config: &MicrovmRuntimeConfig) -> Result<Self> {
        ensure!(
            nix::unistd::geteuid().is_root(),
            "Firecracker jailer requires root privileges"
        );
        kvm_ioctls::Kvm::new()
            .context("open KVM")?
            .create_vm()
            .context("create KVM virtual machine")?;
        check_controllers(Path::new("/sys/fs/cgroup"))?;

        let firecracker = File::open(executable(&config.firecracker)?)?;
        let jailer = File::open(executable(&config.jailer)?)?;
        let version = mantissa_guest::artifact::release()?.firecracker;

        for (name, file) in [("Firecracker", &firecracker), ("Jailer", &jailer)] {
            let path = descriptor_path(file);
            let metadata = file.metadata()?;
            ensure!(
                metadata.uid() == 0 && metadata.permissions().mode() & 0o022 == 0,
                "{name} executable must be root-owned and protected from other users"
            );
            ensure!(
                metadata.len() <= mantissa_guest::artifact::MAX_PROGRAM_BYTES,
                "{name} executable exceeds its size limit"
            );
            mantissa_guest::artifact::verify_static_elf(&fs::read(&path)?, std::env::consts::ARCH)?;

            let output = Command::new(&path)
                .arg("--version")
                .env_clear()
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()?;
            let expected = format!("{name} v{version}");
            ensure!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).lines().next()
                        == Some(expected.as_str()),
                "{name} does not match the supported release"
            );
        }

        Ok(Self {
            digest: mantissa_guest::artifact::sha256(&descriptor_path(&firecracker))?,
            bytes: firecracker.metadata()?.len(),
            firecracker,
            jailer,
        })
    }
}

/// Restricts host state to the daemon before any instance identity or secret is used.
pub(super) fn initialize(config: &MicrovmRuntimeConfig, node_id: Uuid) -> Result<File> {
    private_directory(&config.state_root)?;
    private_directory(&config.state_root.join("instances"))?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(config.state_root.join("backend.lock"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .context("Firecracker state is already owned by another daemon")?;
    prepare_controllers(&cgroup_parent(node_id))?;

    // The host holds decrypted launch settings briefly before guest delivery.
    // A daemon core dump must not turn that memory into a persistent secret file.
    rustix::process::setrlimit(
        rustix::process::Resource::Core,
        rustix::process::Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )?;

    Ok(lock)
}

/// Host resources assigned to the jail for one boot.
pub(super) struct Jail {
    pub uid: u32,
    pub resources: RuntimeReservation,
    pub gpus: Vec<String>,
}

/// Prepares cgroup limits and private jail files before the VMM can execute.
pub(super) fn prepare(
    paths: &Paths,
    tools: &Tools,
    image: &PreparedImage,
    boot: &PreparedBoot,
    jail: Jail,
    deadline: super::StartupDeadline,
) -> Result<()> {
    let Jail {
        uid,
        resources,
        gpus,
    } = jail;

    deadline.check("preparing the VMM jail")?;
    private_directory(&paths.instance)?;
    private_directory(&paths.jail.join("exec"))?;
    private_directory(&paths.root)?;
    private_directory(&paths.root.join("boot"))?;
    fs::set_permissions(paths.root.join("boot"), fs::Permissions::from_mode(0o555))?;
    prepare_cgroup(paths, resources)?;

    let alias = paths.jail.join("exec/firecracker");
    bind(&descriptor_path(&tools.firecracker), &alias, true)?;
    bind(
        &boot.files.directory.join("kernel"),
        &paths.root.join("boot/kernel"),
        true,
    )?;
    bind(
        &boot.files.directory.join("initramfs.cpio"),
        &paths.root.join("boot/initramfs.cpio"),
        true,
    )?;

    // Only a private writable inode changes ownership. Cached application and boot files
    // retain their original ownership and read-only mounts.
    std::os::unix::fs::chown(&image.disk_path, Some(uid), Some(uid))?;
    bind(
        &image.disk_path,
        &paths.root.join("application.ext4"),
        false,
    )?;

    let console = console_file(&paths.instance.join("console"))?;
    let parent_group = paths.cgroup.strip_prefix("/sys/fs/cgroup")?;
    let mut command = Command::new(descriptor_path(&tools.jailer));
    command
        .args(["--exec-file"])
        .arg(alias)
        .args([
            "--id",
            &paths.id,
            "--uid",
            &uid.to_string(),
            "--gid",
            &uid.to_string(),
        ])
        .arg("--chroot-base-dir")
        .arg(&paths.jail_base)
        .args(["--cgroup-version", "2", "--parent-cgroup"])
        .arg(parent_group)
        .args(["--new-pid-ns", "--", "--api-sock", "/api.sock"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(console.try_clone()?)
        .stderr(console);

    let passthrough = !gpus.is_empty();
    if passthrough {
        super::vfio::prepare_jail(&paths.root, &gpus, uid)?;
        command.arg("--enable-pci");
    }

    let group = OpenOptions::new()
        .write(true)
        .open(paths.cgroup.join("cgroup.procs"))?;
    let parent = nix::unistd::getpid();

    // Until the child enters its recorded cgroup, daemon death must kill it.
    // Checking the parent also covers death before the child could arm that signal.
    // All calls in this hook are allocation-free system calls after fork.
    unsafe {
        command.pre_exec(move || {
            rustix::process::set_parent_process_death_signal(Some(rustix::process::Signal::KILL))?;

            if nix::unistd::getppid() != parent {
                return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
            }

            // In cgroup.procs, zero means the writing process. Joining before exec
            // makes the jailer and every later VMM child discoverable after a crash.
            if rustix::io::write(&group, b"0")? != 1 {
                return Err(std::io::Error::from_raw_os_error(libc::EIO));
            }

            rustix::process::set_parent_process_death_signal(None)?;
            nix::unistd::setsid().map_err(std::io::Error::from)?;

            // VFIO pins all guest RAM. The jailer inherits this limit, so raise it
            // only in the child that will own this VM's devices.
            if passthrough {
                rustix::process::setrlimit(
                    rustix::process::Resource::Memlock,
                    rustix::process::Rlimit {
                        current: Some(resources.guest_memory_bytes),
                        maximum: Some(resources.guest_memory_bytes),
                    },
                )?;
            }

            rustix::process::setrlimit(
                rustix::process::Resource::Core,
                rustix::process::Rlimit {
                    current: Some(0),
                    maximum: Some(0),
                },
            )?;
            Ok(())
        });
    }

    deadline.check("preparing the VMM jail")?;
    let mut child = command.spawn().context("start Firecracker jailer")?;
    let status = loop {
        if let Some(status) = child.try_wait().context("wait for Firecracker jailer")? {
            break status;
        }

        if let Err(error) = deadline.check("starting the Firecracker jailer") {
            let _ = child.kill();
            let _ = child.wait();
            return Err(error.into());
        }

        std::thread::sleep(Duration::from_millis(10));
    };
    ensure!(
        status.success(),
        "Firecracker jailer exited before launching the VMM"
    );
    unbind(&paths.jail.join("exec/firecracker"))?;

    Ok(())
}

/// Creates a private name for one claimed device without changing the shared mapper node.
pub(super) fn create_volume_alias(
    paths: &Paths,
    drive: &str,
    uid: u32,
    number: u64,
    read_only: bool,
) -> Result<String> {
    use nix::sys::stat::{Mode, SFlag, mknod};

    private_directory(&paths.root)?;
    let path = paths.root.join(drive);
    let mode = if read_only { 0o400 } else { 0o600 };
    mknod(
        &path,
        SFlag::S_IFBLK,
        Mode::from_bits_truncate(mode),
        number as libc::dev_t,
    )
    .context("create jailed volume device")?;
    std::os::unix::fs::chown(&path, Some(uid), Some(uid))?;

    let device = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;

    Ok(mantissa_guest::drive_serial(&device)?)
}

/// Removes resources only after the caller has verified an empty instance cgroup.
/// Repeated cleanup also handles interrupted bind mounts and a missing jail directory.
pub(super) fn cleanup(paths: &Paths) -> Result<()> {
    ensure!(
        super::process::members(&paths.cgroup)?.is_empty(),
        "VMM cgroup is still occupied during cleanup"
    );

    for path in [
        paths.root.join("application.ext4"),
        paths.root.join("boot/initramfs.cpio"),
        paths.root.join("boot/kernel"),
        paths.instance.join("console"),
        paths.jail.join("exec/firecracker"),
    ] {
        unbind(&path)?;
    }

    for directory in [&paths.jail, &paths.instance] {
        match fs::remove_dir_all(directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("remove stopped microVM files"),
        }
    }

    match fs::remove_dir(&paths.cgroup) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("remove stopped VMM cgroup"),
    }

    Ok(())
}

/// Shares immutable sources through read-only mounts without granting their cache paths to the VM.
fn bind(source: &Path, target: &Path, read_only: bool) -> Result<()> {
    OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(target)?;
    mount(
        Some(source),
        target,
        None::<&str>,
        MsFlags::MS_BIND,
        None::<&str>,
    )
    .with_context(|| {
        format!(
            "bind microVM file {} to {}",
            source.display(),
            target.display()
        )
    })?;

    if read_only {
        mount(
            None::<&str>,
            target,
            None::<&str>,
            MsFlags::MS_BIND
                | MsFlags::MS_REMOUNT
                | MsFlags::MS_RDONLY
                | MsFlags::MS_NOSUID
                | MsFlags::MS_NODEV,
            None::<&str>,
        )
        .with_context(|| format!("protect immutable microVM file {}", target.display()))?;
    }

    Ok(())
}

/// Keeps an absent or already detached mount safely repeatable during recovery.
fn unbind(path: &Path) -> Result<()> {
    match umount(path) {
        Ok(()) | Err(nix::errno::Errno::EINVAL | nix::errno::Errno::ENOENT) => Ok(()),
        Err(error) => Err(error).context("detach owned microVM file"),
    }
}

/// Keeps console storage bounded in a private tmpfs that survives daemon death.
/// A full console fails writes without blocking the VMM or limiting application disk I/O.
fn console_file(directory: &Path) -> Result<File> {
    private_directory(directory)?;
    let options = format!("size={CONSOLE_BYTES},nr_inodes=4,mode=0700");
    mount(
        Some("tmpfs"),
        directory,
        Some("tmpfs"),
        MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        Some(options.as_str()),
    )
    .context("mount bounded VMM console")?;

    OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(directory.join("vmm.log"))
        .context("open bounded VMM console")
}

/// Sets all host thread limits before the jailer moves itself into this leaf cgroup.
fn prepare_cgroup(paths: &Paths, resources: RuntimeReservation) -> Result<()> {
    fs::create_dir(&paths.cgroup)?;
    let quota = resources
        .reserved_cpu_millis
        .checked_mul(100)
        .context("VMM CPU quota overflow")?;

    for (name, value) in [
        ("cpu.max", format!("{quota} 100000")),
        ("memory.max", resources.reserved_memory_bytes.to_string()),
        ("memory.swap.max", "0".into()),
        ("pids.max", "128".into()),
    ] {
        fs::write(paths.cgroup.join(name), value)?;
    }

    Ok(())
}

/// Verifies controller delegation before advertising admission or creating an instance.
fn prepare_controllers(parent: &Path) -> Result<()> {
    let root = Path::new("/sys/fs/cgroup");
    let family = parent.parent().context("VMM cgroup family")?;

    for directory in [root, family, parent] {
        fs::create_dir_all(directory)?;
        check_controllers(directory)?;

        fs::write(
            directory.join("cgroup.subtree_control"),
            "+cpu +memory +pids",
        )?;
    }

    Ok(())
}

/// Verify that the daemon can configure CPU, memory and process limits.
/// Opening the control file for writing leaves the current limits untouched.
fn check_controllers(directory: &Path) -> Result<()> {
    let controllers = fs::read_to_string(directory.join("cgroup.controllers"))
        .context("Firecracker requires cgroup v2")?;
    for required in ["cpu", "memory", "pids"] {
        ensure!(
            controllers.split_whitespace().any(|name| name == required),
            "required VMM cgroup controller is unavailable: {required}"
        );
    }

    OpenOptions::new()
        .write(true)
        .open(directory.join("cgroup.subtree_control"))
        .context("Firecracker requires writable cgroup v2 controllers")?;

    Ok(())
}

/// Keeps all instance cgroups under the durable node identity rather than workload names.
pub(super) fn cgroup_parent(node_id: Uuid) -> PathBuf {
    Path::new("/sys/fs/cgroup/mantissa-firecracker").join(node_id.to_string())
}

/// Uses the verified open executable even if an installation update replaces its original path.
pub(super) fn descriptor_path(file: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Keeps instance files behind real root-owned directories that a jailed UID cannot replace.
fn private_directory(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    let metadata = fs::symlink_metadata(path)?;
    ensure!(
        metadata.is_dir() && metadata.uid() == 0,
        "microVM directory must be a real directory owned by root"
    );
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;

    Ok(())
}

/// Resolves configured tools through Rust's PATH handling without spawning a shell.
fn executable(path: &Path) -> Result<PathBuf> {
    if path.components().count() > 1 {
        return path
            .canonicalize()
            .context("resolve configured Firecracker tool");
    }

    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|directory| directory.join(path))
        .find(|candidate| candidate.is_file())
        .context("configured Firecracker tool is not installed")?
        .canonicalize()
        .context("resolve Firecracker tool")
}
