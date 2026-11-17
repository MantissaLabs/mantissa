use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use anyhow::{Result, ensure};
use mantissa_guest::model::{BlockMount, Configuration, Filesystem, Limits, Phase, SecretFile};
use mantissa_sandbox_policy::{
    RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
    RuntimeSandboxPolicy,
};

use super::fixture::{Vm, boot, boot_with_disks, filesystem_uuid, ready};

/// Supplies the same process defaults for configuration tests without invoking a host
/// container.
pub(super) fn configuration(vm: &Vm) -> Configuration {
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
    }
}

/// Creates a host-owned filesystem whose UUID is read independently from guest
/// verification.
fn disk(path: &Path, filesystem: Filesystem) -> Result<String> {
    // XFS requires at least 300 MiB even though this fixture writes very little data.
    fs::File::create(path)?.set_len(320 * 1024 * 1024)?;
    let status = match filesystem {
        Filesystem::Ext4 => Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4"])
            .arg(path)
            .status()?,
        Filesystem::Xfs => Command::new("mkfs.xfs")
            .args(["-q", "-f"])
            .arg(path)
            .status()?,
    };
    ensure!(status.success(), "create persistent guest test disk");

    filesystem_uuid(path, filesystem)
}

/// Exercises stable drive serials, both supported filesystems, shared limits, and tmpfs
/// secrets.
#[tokio::test(flavor = "current_thread")]
async fn guest_configures_disks_secrets_groups_and_process_limits() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let directory = tempfile::tempdir()?;
            let ext4 = directory.path().join("data.ext4");
            let xfs = directory.path().join("data.xfs");
            let ext4_uuid = disk(&ext4, Filesystem::Ext4)?;
            let xfs_uuid = disk(&xfs, Filesystem::Xfs)?;
            let (mut vm, identity) =
                boot_with_disks(None, None, &[("data-ext4", &ext4), ("data-xfs", &xfs)])?;
            let client = ready(&mut vm, &identity).await?;
            let mut configuration = configuration(&vm);
            configuration.mounts = vec![
                BlockMount {
                    drive_id: "data-ext4".into(),
                    serial: mantissa_guest::drive_serial(&fs::File::open(&ext4)?)?,
                    filesystem: Filesystem::Ext4,
                    filesystem_uuid: ext4_uuid,
                    target: "/data".into(),
                    read_only: false,
                },
                BlockMount {
                    drive_id: "data-xfs".into(),
                    serial: mantissa_guest::drive_serial(&fs::File::open(&xfs)?)?,
                    filesystem: Filesystem::Xfs,
                    filesystem_uuid: xfs_uuid,
                    target: "/archive".into(),
                    read_only: true,
                },
            ];
            configuration.secrets.push(SecretFile {
                target: "/run/credentials/token".into(),
                bytes: b"guest-only-secret".to_vec().into(),
                mode: 0o400,
                uid: 0,
                gid: 0,
            });
            let mut rejected = configuration.clone();
            rejected.mounts[0].filesystem_uuid = uuid::Uuid::nil().to_string();

            ensure!(
                client.configure(&rejected).await.is_err(),
                "guest accepted a mismatched persistent disk"
            );
            ensure!(
                client.inspect().await?.phase == Phase::AwaitingConfiguration,
                "disk preflight changed guest state"
            );

            client.configure(&configuration).await?;
            client.configure(&configuration).await?;
            client.start().await?;
            client.configure(&configuration).await?;

            for mode in ["configuration", "process-limit", "check-isolation"] {
                let result = client
                    .exec(&["/payload".into(), mode.into()], Duration::from_secs(10))
                    .await?;
                ensure!(
                    result.exit_code == 0 && !result.timed_out,
                    "guest {mode} check failed: {result:?}"
                );
            }

            client.stop(Duration::from_millis(100)).await?;

            Ok(())
        })
        .await
}

/// An application OOM must end its workload while preserving the supervisor and reconnect
/// path.
#[tokio::test(flavor = "current_thread")]
async fn guest_application_oom_preserves_supervisor() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut vm, identity) = boot(None, None)?;
            let client = ready(&mut vm, &identity).await?;
            let mut configuration = configuration(&vm);
            configuration.command.push("oom".into());
            configuration.limits.memory_bytes = 24 * 1024 * 1024;

            client.configure(&configuration).await?;
            client.start().await?;
            tokio::time::timeout(Duration::from_secs(15), async {
                let mut status = tokio::time::interval(Duration::from_millis(20));

                loop {
                    status.tick().await;
                    let current = client.inspect().await?;

                    if current.phase == Phase::Exited {
                        ensure!(
                            current.exit_code == 128 + libc::SIGKILL,
                            "application did not exit through OOM: {current:?}"
                        );

                        return Ok::<_, anyhow::Error>(());
                    }
                }
            })
            .await??;

            drop(client);
            let client = ready(&mut vm, &identity).await?;
            ensure!(
                client.inspect().await?.phase == Phase::Exited,
                "supervisor lost the OOM exit result"
            );
            client.stop(Duration::ZERO).await?;

            Ok(())
        })
        .await
}

/// The trusted helper must apply the same typed filesystem and network policy to main and
/// exec.
#[tokio::test(flavor = "current_thread")]
async fn guest_sandbox_policy_applies_to_main_and_exec() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut vm, identity) = boot(None, None)?;
            let client = ready(&mut vm, &identity).await?;
            let mut configuration = configuration(&vm);
            configuration.command.push("sandbox-main".into());
            configuration.sandbox = Some(RuntimeSandboxPolicy {
                working_directory: Some("/".into()),
                filesystem: vec![
                    RuntimeSandboxPathRule::directory("/", RuntimeSandboxAccessMode::Read),
                    RuntimeSandboxPathRule::directory("/tmp", RuntimeSandboxAccessMode::ReadWrite),
                ],
                network: RuntimeSandboxNetworkMode::Blocked,
            });

            client.configure(&configuration).await?;
            client.start().await?;
            let output =
                tokio::time::timeout(Duration::from_secs(10), client.logs(0, true)).await??;
            ensure!(
                output
                    .entries
                    .iter()
                    .any(|entry| entry.bytes == b"sandbox-ready\n"),
                "main process did not enforce its policy: {output:?}"
            );

            let output = client
                .exec(
                    &["/payload".into(), "sandbox-exec".into()],
                    Duration::from_secs(5),
                )
                .await?;
            ensure!(
                output.exit_code == 0,
                "exec process did not enforce its policy: {output:?}"
            );
            client.stop(Duration::from_millis(100)).await?;

            Ok(())
        })
        .await
}

/// A failed image path must remain safely retryable after disk and device mounts already
/// exist.
#[tokio::test(flavor = "current_thread")]
async fn guest_retries_partial_setup_without_following_image_symlinks() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut vm, identity) = boot(None, None)?;
            let client = ready(&mut vm, &identity).await?;
            let mut configuration = configuration(&vm);
            configuration.secrets.push(SecretFile {
                target: "/untrusted-link/token".into(),
                bytes: b"never-follow-an-image-link".to_vec().into(),
                mode: 0o400,
                uid: 0,
                gid: 0,
            });

            for _ in 0..2 {
                let error = client
                    .configure(&configuration)
                    .await
                    .expect_err("guest followed an image-controlled directory link");
                ensure!(
                    error.to_string().contains("open guest system directory"),
                    "retry failed before reaching the same protected path: {error}"
                );
                ensure!(
                    client.inspect().await?.phase == Phase::AwaitingConfiguration,
                    "partial setup allowed the guest to start"
                );
            }

            configuration.secrets.clear();
            ensure!(
                client.configure(&configuration).await.is_err(),
                "partial setup accepted a different configuration"
            );
            ensure!(
                client.start().await.is_err(),
                "partial setup started an application"
            );

            Ok(())
        })
        .await
}
