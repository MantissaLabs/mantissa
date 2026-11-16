#![cfg(target_os = "linux")]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa::runtime::guest::{
    boot_arguments,
    client::Client,
    model::{Configuration, Identity, Network, Phase},
};
use mantissa_guest_build::{Manifest, check_tool, release};
use tempfile::TempDir;

#[path = "guest/initramfs.rs"]
mod initramfs;

struct Vm {
    process: Child,
    _directory: TempDir,
    socket: PathBuf,
}

struct Tap(String);

impl Tap {
    /// Creates a uniquely named TAP so the guest network test does not reuse host links.
    fn create() -> Result<Self> {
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
fn boot(tap: Option<&Tap>) -> Result<(Vm, Identity)> {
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
async fn ready(vm: &mut Vm, identity: &Identity) -> Result<Client> {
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

/// Exercises the packaged supervisor across host reconnects and child exits.
/// The test supplies a separate kernel and workload disk without implicit builds.
#[tokio::test(flavor = "current_thread")]
async fn guest_boots_with_explicit_artifacts() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        eprintln!(
            "skipping Firecracker guest boot test because MANTISSA_RUN_GUEST_TESTS is not set"
        );
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let tap = if std::env::var_os("MANTISSA_RUN_GUEST_NETWORK_TESTS").is_some() {
                Some(Tap::create()?)
            } else {
                None
            };
            let (mut vm, identity) = boot(tap.as_ref())?;
            let client = ready(&mut vm, &identity).await?;

            ensure!(
                client.inspect().await?.phase == Phase::AwaitingConfiguration,
                "guest must wait for configuration"
            );

            let mut stale = identity.clone();
            stale.launch.push('x');
            ensure!(
                Client::connect(&vm.socket, &stale, Duration::from_secs(2))
                    .await
                    .is_err(),
                "guest accepted a stale launch"
            );
            ensure!(
                client.start().await.is_err(),
                "guest started before configuration"
            );

            let networks = if tap.is_some() {
                vec![
                    Network {
                        mac: [2, 0, 0, 0, 0, 1],
                        address: "192.0.2.2".parse()?,
                        prefix: 24,
                        mtu: 1280,
                    },
                    Network {
                        mac: [2, 0, 0, 0, 0, 1],
                        address: "fd00::2".parse()?,
                        prefix: 64,
                        mtu: 1280,
                    },
                ]
            } else {
                vec![]
            };
            let configuration = Configuration {
                command: vec!["/payload".into()],
                environment: vec![("GREETING".into(), "from-host".into())],
                directory: "/".into(),
                uid: 0,
                gid: 0,
                networks,
                dns_servers: vec!["10.0.0.53".parse()?],
            };

            client.configure(&configuration).await?;
            ensure!(
                client.start().await?.phase == Phase::Running,
                "guest workload did not start"
            );

            let first =
                tokio::time::timeout(Duration::from_secs(5), client.logs(0, true)).await??;

            ensure!(
                first
                    .entries
                    .iter()
                    .all(|entry| entry.timestamp_nanos > 1_700_000_000_000_000_000),
                "guest clock was not initialized from the host"
            );
            ensure!(
                first
                    .entries
                    .iter()
                    .any(|entry| entry.bytes == b"ready:from-host\n"),
                "workload environment was not configured"
            );
            drop(client);

            let client = Client::connect(&vm.socket, &identity, Duration::from_secs(2)).await?;
            let output = client
                .exec(&["/payload".into(), "exec".into()], Duration::from_secs(2))
                .await?;

            ensure!(
                output.exit_code == 7
                    && output.stdout == b"exec:from-host\nnameserver 10.0.0.53\n"
                    && output.stderr == b"stderr\n",
                "guest exec returned unexpected output: {output:?}"
            );

            if tap.is_some() {
                let output = client
                    .exec(
                        &["/payload".into(), "network".into()],
                        Duration::from_secs(2),
                    )
                    .await?;

                ensure!(
                    output.exit_code == 0 && output.stdout == b"1280\n",
                    "guest network setup failed: {output:?}"
                );
            }

            for mode in ["detached", "detached-wait"] {
                let timeout = if mode == "detached-wait" {
                    Duration::from_secs(1)
                } else {
                    Duration::from_secs(3)
                };
                let output = client
                    .exec(&["/payload".into(), mode.into()], timeout)
                    .await?;
                let pid = std::str::from_utf8(&output.stdout)?.trim().to_owned();

                ensure!(pid.parse::<u32>().is_ok(), "missing detached child PID");
                ensure!(
                    output.timed_out == (mode == "detached-wait"),
                    "unexpected detached exec deadline result: {output:?}"
                );

                let probe = client
                    .exec(
                        &["/payload".into(), "check-dead".into(), pid],
                        Duration::from_secs(2),
                    )
                    .await?;

                ensure!(
                    probe.exit_code == 0,
                    "exec returned with a running detached child: {probe:?}"
                );
            }

            let groups = client
                .exec(
                    &["/payload".into(), "check-groups".into()],
                    Duration::from_secs(2),
                )
                .await?;

            ensure!(
                groups.exit_code == 0,
                "exec cgroups were retained: {groups:?}"
            );

            let output = client
                .exec(
                    &["/payload".into(), "sleep".into()],
                    Duration::from_millis(50),
                )
                .await?;

            ensure!(output.timed_out, "guest exec did not enforce its deadline");
            ensure!(
                client.inspect().await?.phase == Phase::Running,
                "exec timeout stopped the workload"
            );

            ensure!(
                client.stop(Duration::from_millis(100)).await?.phase == Phase::Exited,
                "guest workload did not stop"
            );

            let end =
                tokio::time::timeout(Duration::from_secs(5), client.logs(first.next_cursor, true))
                    .await??;

            ensure!(
                end.finished,
                "guest logs did not finish after workload stop"
            );

            Ok(())
        })
        .await
}
