#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa_guest::{boot_arguments, client::Client, model::Identity};
use mantissa_guest_build::{Manifest, check_tool, release};
use tempfile::TempDir;

#[path = "../guest/initramfs.rs"]
mod initramfs;

pub(crate) struct Vm {
    process: Child,
    _directory: TempDir,
    pub(crate) socket: PathBuf,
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

/// Boots explicitly built guest artifacts with a separate kernel and workload disk.
pub(crate) fn boot(tap: Option<&Tap>, application: Option<&Path>) -> Result<(Vm, Identity)> {
    check_tool(
        Command::new("firecracker").arg("--version"),
        &format!("v{}", release()?.firecracker),
    )?;

    let artifacts = PathBuf::from(
        std::env::var_os("MANTISSA_GUEST_ARTIFACTS")
            .context("MANTISSA_GUEST_ARTIFACTS must name an explicit guest build directory")?,
    );
    let manifest = Manifest::load(&artifacts)?;
    manifest.verify(&artifacts, std::env::consts::ARCH)?;

    let kernel = PathBuf::from(
        std::env::var_os("MANTISSA_GUEST_TEST_KERNEL")
            .context("MANTISSA_GUEST_TEST_KERNEL must name an explicitly prepared kernel")?,
    )
    .canonicalize()?;
    ensure!(kernel.is_file(), "guest test kernel is not a file");

    let directory = tempfile::tempdir()?;
    let image = if let Some(application) = application {
        application.to_path_buf()
    } else {
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("etc"))?;
        std::os::unix::fs::symlink("/missing/resolver", root.join("etc/resolv.conf"))?;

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

    let initramfs = directory.path().join("initramfs.cpio");
    fs::write(
        &initramfs,
        initramfs::bytes(&fs::read(artifacts.join("mantissa-guest-init"))?),
    )?;

    let socket = directory.path().join("vsock.sock");
    let identity = Identity::for_build(manifest.build, uuid::Uuid::new_v4().to_string());
    let mut config = serde_json::json!({
        "boot-source": {
            "kernel_image_path": kernel,
            "initrd_path": initramfs,
            "boot_args": boot_arguments(&identity.launch)?,
        },
        "drives": [{
            "drive_id": "payload",
            "path_on_host": image,
            "is_root_device": false,
            "is_read_only": false,
        }],
        "machine-config": {
            "vcpu_count": 1,
            "mem_size_mib": 128,
        },
        "vsock": {
            "vsock_id": "control",
            "guest_cid": 3,
            "uds_path": socket,
        },
    });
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
    let process = Command::new("firecracker")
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
