#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa_guest::model::{Configuration, Filesystem, Limits};
use mantissa_guest::{boot_arguments, client::Client, model::Identity};
use mantissa_guest_build::{check_tool, release};
use tempfile::TempDir;

pub(crate) struct Vm {
    process: Child,
    _directory: TempDir,
    pub(crate) socket: PathBuf,
    pub(crate) application: mantissa_guest::model::ApplicationDisk,
}

pub(crate) struct Tap(String);

impl Tap {
    /// Creates a uniquely named TAP so the guest network test does not reuse host links.
    pub(crate) fn create() -> Result<Self> {
        ensure!(
            unsafe { libc::geteuid() } == 0,
            "guest network test requires root"
        );

        let name = format!("mg{}", &uuid::Uuid::new_v4().simple().to_string()[..10]);
        let status = Command::new("ip")
            .args(["tuntap", "add", "dev", &name, "mode", "tap"])
            .status()?;
        ensure!(status.success(), "create guest test TAP");

        let tap = Self(name);
        let status = Command::new("ip")
            .args(["link", "set", "dev", &tap.0, "mtu", "1280", "up"])
            .status()?;
        ensure!(status.success(), "bring guest test TAP up");

        Ok(tap)
    }
}

impl Drop for Tap {
    /// Removes the test's TAP even when a guest assertion fails.
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "delete", "dev", &self.0])
            .status();
    }
}

impl Drop for Vm {
    /// Terminates and reaps the test VM even when a guest assertion fails.
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

/// Supplies the same process defaults for configuration tests without invoking a host
/// container.
pub(crate) fn configuration(vm: &Vm) -> Configuration {
    Configuration {
        command: vec!["/payload".into()],
        environment: vec![("GREETING".into(), "configured".into())],
        directory: "/".into(),
        uid: 0,
        gid: 0,
        networks: vec![],
        dns_servers: vec![],
        application: vm.application.clone(),
        mounts: vec![],
        routes: vec![],
        groups: vec![1234, 5678],
        stop_signal: libc::SIGTERM,
        limits: Limits {
            cpu_millis: 1000,
            memory_bytes: 48 * 1024 * 1024,
            processes: 12,
        },
        secrets: vec![],
        sandbox: None,
        gpu_count: 0,
        open_stdin: false,
        tty: false,
    }
}

/// Boot the guest selected by the test runner with a disposable workload disk.
pub(crate) fn boot(tap: Option<&Tap>, application: Option<&Path>) -> Result<(Vm, Identity)> {
    boot_with_disks(tap, application, &[])
}

/// Boot the verified guest with the test workload. Attach persistent disks first
/// so the guest must identify the application disk by its serial number.
pub(crate) fn boot_with_disks(
    tap: Option<&Tap>,
    application: Option<&Path>,
    disks: &[(&str, &Path)],
) -> Result<(Vm, Identity)> {
    boot_with_transport(tap, application, disks, false)
}

/// Exercise the PCI transport used for GPU launches without requiring a physical GPU.
pub(crate) fn boot_with_transport(
    tap: Option<&Tap>,
    application: Option<&Path>,
    disks: &[(&str, &Path)],
    pci: bool,
) -> Result<(Vm, Identity)> {
    let artifacts = PathBuf::from(
        std::env::var_os("MANTISSA_GUEST_ARTIFACTS")
            .context("missing guest files. Run scripts/run-firecracker-tests.sh")?,
    );

    check_tool(
        Command::new("firecracker").arg("--version"),
        &format!("v{}", release()?.firecracker),
    )?;

    let configuration = mantissa_guest_build::bundle::verify(&artifacts)?;
    let manifest = configuration.programs;

    // Local tests must catch a stale guest even when its protocol still matches.
    // A signed release can legitimately come from a different checkout.
    if std::env::var("MANTISSA_GUEST_SOURCE")? != "release" {
        ensure!(
            manifest.build == mantissa_guest::BUILD,
            "the guest was built from different sources than the test binary"
        );
    }

    let kernel = artifacts.join("kernel").canonicalize()?;
    let initramfs = artifacts.join("initramfs.cpio").canonicalize()?;

    let directory = tempfile::tempdir()?;
    let image = if let Some(application) = application {
        application.to_path_buf()
    } else {
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("etc"))?;
        std::os::unix::fs::symlink("/missing/resolver", root.join("etc/resolv.conf"))?;
        std::os::unix::fs::symlink("/run", root.join("untrusted-link"))?;

        let payload = root.join("payload");
        let status = Command::new("rustc")
            .args([
                "--edition=2024",
                "-C",
                "target-feature=+crt-static",
                "-C",
                "link-arg=-s",
                "-O",
            ])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/guest/payload.rs"))
            .arg("-o")
            .arg(&payload)
            .status()?;
        ensure!(status.success(), "compile static guest test payload");

        let image = directory.path().join("payload.ext4");
        fs::File::create(&image)?.set_len(32 * 1024 * 1024)?;

        let status = Command::new("mke2fs")
            .args(["-q", "-t", "ext4", "-F", "-d"])
            .arg(root)
            .arg(&image)
            .status()?;
        ensure!(status.success(), "create guest test disk");
        image
    };

    let socket = directory.path().join("vsock.sock");
    let identity = Identity::for_build(manifest.build, uuid::Uuid::new_v4().to_string());
    let mut config = serde_json::json!({
        "boot-source": {
            "kernel_image_path": kernel,
            "initrd_path": initramfs,
            "boot_args": boot_arguments(&identity.launch)?,
        },
        "machine-config": {
            "vcpu_count": 1,
            "mem_size_mib": if configuration.nvidia_driver.is_some() { 1152 } else { 128 },
        },
        "vsock": {
            "vsock_id": "control",
            "guest_cid": 3,
            "uds_path": socket,
        },
    });
    let mut drives: Vec<_> = disks
        .iter()
        .map(|(id, path)| {
            serde_json::json!({
                "drive_id": id,
                "path_on_host": path,
                "is_root_device": false,
                "is_read_only": false,
                "cache_type": "Writeback",
            })
        })
        .collect();
    drives.push(serde_json::json!({
        "drive_id": mantissa_guest::model::APPLICATION_DRIVE_ID,
        "path_on_host": image,
        "is_root_device": false,
        "is_read_only": false,
        "cache_type": "Writeback",
    }));
    config["drives"] = serde_json::json!(drives);

    if let Some(tap) = tap {
        config["network-interfaces"] = serde_json::json!([{
            "iface_id": "overlay",
            "host_dev_name": tap.0,
            "guest_mac": "02:00:00:00:00:01",
        }]);
    }

    let config_path = directory.path().join("firecracker.json");
    fs::write(&config_path, serde_json::to_vec_pretty(&config)?)?;

    let output = fs::File::create(directory.path().join("console.log"))?;
    let mut command = Command::new("firecracker");
    if pci {
        command.arg("--enable-pci");
    }

    let process = command
        .args(["--no-api", "--config-file"])
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(output.try_clone()?)
        .stderr(output)
        .spawn()
        .context("start Firecracker")?;

    Ok((
        Vm {
            process,
            socket,
            application: application_identity(&image)?,
            _directory: directory,
        },
        identity,
    ))
}

/// Waits for the real guest handshake and includes console output if boot fails.
pub(crate) async fn ready(vm: &mut Vm, identity: &Identity) -> Result<Client> {
    let result = tokio::time::timeout(Duration::from_secs(20), async {
        let mut retry = tokio::time::interval(Duration::from_millis(25));

        loop {
            retry.tick().await;
            ensure!(
                vm.process.try_wait()?.is_none(),
                "Firecracker exited before guest readiness"
            );

            if let Ok(client) =
                Client::connect(&vm.socket, identity, Duration::from_millis(250)).await
            {
                return Ok(client);
            }
        }
    })
    .await;

    let error = match result {
        Ok(Ok(client)) => return Ok(client),
        Ok(Err(error)) => error.to_string(),
        Err(error) => error.to_string(),
    };

    anyhow::bail!(
        "guest did not become ready: {error}\n{}",
        fs::read_to_string(vm._directory.path().join("console.log"))?
    )
}

/// Reads the prepared ext4 identity independently of the guest's own block-device
/// verifier.
fn application_identity(path: &Path) -> Result<mantissa_guest::model::ApplicationDisk> {
    let file = fs::File::open(path)?;

    Ok(mantissa_guest::model::ApplicationDisk {
        drive_id: mantissa_guest::model::APPLICATION_DRIVE_ID.into(),
        serial: mantissa_guest::drive_serial(&file)?,
        filesystem_uuid: filesystem_uuid(path, Filesystem::Ext4)?,
    })
}

/// Reads UUID fields independently of the guest verifier so boot tests can detect
/// disagreement between the disk attached by the host and the disk selected by the guest.
pub(crate) fn filesystem_uuid(path: &Path, filesystem: Filesystem) -> Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    const EXT4_SUPERBLOCK_START: u64 = 1024;
    const EXT4_UUID_OFFSET: u64 = 104;
    const XFS_UUID_OFFSET: u64 = 32;

    let offset = match filesystem {
        Filesystem::Ext4 => EXT4_SUPERBLOCK_START + EXT4_UUID_OFFSET,
        Filesystem::Xfs => XFS_UUID_OFFSET,
    };
    let mut file = fs::File::open(path)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut bytes = [0; 16];
    file.read_exact(&mut bytes)?;

    Ok(uuid::Uuid::from_bytes(bytes).to_string())
}
