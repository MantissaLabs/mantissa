#![cfg(target_os = "linux")]

use anyhow::{Context, Result, ensure};
use mantissa_guest::{
    client::Client,
    model::{Configuration, Identity, Network, Phase, Route, StreamExecRequest},
};
use std::path::Path;
use std::time::Duration;

#[path = "common/guest.rs"]
mod fixture;
use fixture::{Tap, boot, ready};

// This November 2023 timestamp provides a lower bound for an initialized guest
// clock. Time measured since boot would still be near the Unix epoch.
const INITIALIZED_GUEST_CLOCK_NANOS: u64 = 1_700_000_000_000_000_000;

#[path = "guest/configuration.rs"]
mod configuration;

/// The kernel must accept the signed NVIDIA module and run its PCI probe.
/// Without an assigned card the guest must stop before accepting a workload.
#[tokio::test(flavor = "current_thread")]
async fn nvidia_guest_requires_hardware() -> Result<()> {
    if std::env::var("MANTISSA_GUEST_SOURCE").as_deref() != Ok("nvidia")
        || std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none()
    {
        return Ok(());
    }

    let (mut vm, identity) = fixture::boot_with_transport(None, None, &[], true)?;
    let Err(error) = ready(&mut vm, &identity).await else {
        anyhow::bail!("NVIDIA guest became ready without a GPU");
    };
    let console = error.to_string();
    ensure!(
        console.contains("NVRM: No NVIDIA")
            && console.contains("load NVIDIA guest module nvidia.ko"),
        "expected the signed driver to probe for a GPU, got {console}"
    );

    Ok(())
}

/// A GPU launch switches every virtio device to PCI, including the control
/// socket and the disk that supplies the workload.
#[tokio::test(flavor = "current_thread")]
async fn guest_configures_application_over_pci() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut vm, identity) = fixture::boot_with_transport(None, None, &[], true)?;
            let client = ready(&mut vm, &identity).await?;

            let mut configuration = fixture::configuration(&vm);
            configuration.gpu_count = 1;

            ensure!(
                client.configure(&configuration).await.is_err(),
                "guest accepted a missing GPU"
            );

            configuration.gpu_count = 0;
            client.configure(&configuration).await?;

            ensure!(
                client.inspect().await?.phase == Phase::Configured,
                "PCI guest did not configure its application disk"
            );

            Ok(())
        })
        .await
}

/// The guest must keep supervising the workload across host reconnects and child exits.
#[tokio::test(flavor = "current_thread")]
async fn guest_supervises_workload_across_host_reconnects() -> Result<()> {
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
            let (mut vm, identity) = boot(tap.as_ref(), None)?;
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
                application: vm.application.clone(),
                mounts: vec![],
                routes: if tap.is_some() {
                    vec![
                        Route {
                            mac: [2, 0, 0, 0, 0, 1],
                            destination: "0.0.0.0".parse()?,
                            prefix: 0,
                            gateway: Some("192.0.2.1".parse()?),
                        },
                        Route {
                            mac: [2, 0, 0, 0, 0, 1],
                            destination: "::".parse()?,
                            prefix: 0,
                            gateway: Some("fd00::1".parse()?),
                        },
                    ]
                } else {
                    vec![]
                },
                groups: vec![],
                stop_signal: libc::SIGTERM,
                limits: mantissa_guest::model::Limits {
                    cpu_millis: 1000,
                    memory_bytes: 64 << 20,
                    processes: 64,
                },
                secrets: vec![],
                sandbox: None,
                gpu_count: 0,
                open_stdin: false,
                tty: false,
            };

            let mut rejected = configuration.clone();
            rejected.application.filesystem_uuid = uuid::Uuid::nil().to_string();
            ensure!(
                client.configure(&rejected).await.is_err(),
                "guest accepted the wrong application disk UUID"
            );
            ensure!(
                client.inspect().await?.phase == Phase::AwaitingConfiguration,
                "rejected configuration changed the guest phase"
            );

            client.configure(&configuration).await?;
            client.configure(&configuration).await?;
            ensure!(
                client.start().await?.phase == Phase::Running,
                "guest workload did not start"
            );

            let running = client.inspect().await?;
            ensure!(
                client.start().await? == running,
                "repeated start changed the application process"
            );
            client.configure(&configuration).await?;

            let first =
                tokio::time::timeout(Duration::from_secs(5), client.logs(0, true)).await??;

            ensure!(
                first
                    .entries
                    .iter()
                    .all(|entry| entry.timestamp_nanos > INITIALIZED_GUEST_CLOCK_NANOS),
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

            check_streamed_exec_disconnect(&client, &vm.socket, &identity).await?;
            ensure!(
                client.inspect().await? == running,
                "exec disconnect changed the workload"
            );

            let groups = client
                .exec(
                    &["/payload".into(), "check-isolation".into()],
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

/// Drops a live command's dedicated socket and checks that its detached child is stopped.
async fn check_streamed_exec_disconnect(
    control: &Client,
    socket: &Path,
    identity: &Identity,
) -> Result<()> {
    let client = Client::connect(socket, identity, Duration::from_secs(2)).await?;
    let options = StreamExecRequest {
        command: vec!["/payload".into(), "detached-wait".into()],
        stdin: false,
        stdout: true,
        stderr: false,
        terminal: None,
    };
    let stream = client.exec_stream(uuid::Uuid::new_v4(), &options).await?;
    let pid = tokio::time::timeout(Duration::from_secs(2), async {
        let mut output = Vec::new();
        while !output.ends_with(b"\n") {
            let chunk = stream
                .read()
                .await?
                .context("exec exited before reporting a child PID")?;
            output.extend(chunk.bytes);
        }

        Ok::<_, anyhow::Error>(std::str::from_utf8(&output)?.trim().parse::<u32>()?)
    })
    .await??;

    drop(client);

    let command = ["/payload".into(), "check-dead".into(), pid.to_string()];
    tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            let probe = control.exec(&command, Duration::from_secs(1)).await?;
            if probe.exit_code == 0 {
                return Ok::<_, anyhow::Error>(());
            }

            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .context("streamed exec left a detached child after disconnect")??;

    Ok(())
}
