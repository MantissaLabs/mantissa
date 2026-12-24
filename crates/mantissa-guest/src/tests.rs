use std::time::Duration;

use crate::Supervisor;
use crate::client::Client;
use crate::model::{Configuration, Identity, Phase};

/// Provides a fixed environment so tests can check that start and exec receive
/// the same settings.
fn configuration(script: &str) -> Configuration {
    Configuration {
        command: vec!["/bin/sh".into(), "-c".into(), script.into()],
        environment: vec![
            ("PATH".into(), "/bin:/usr/bin".into()),
            ("GREETING".into(), "guest ready".into()),
        ],
        directory: "/".into(),
        uid: 0,
        gid: 0,
        networks: vec![],
        dns_servers: vec![],
        application: crate::model::ApplicationDisk {
            drive_id: crate::model::APPLICATION_DRIVE_ID.into(),
            serial: "1234567890".into(),
            filesystem_uuid: "12345678-1234-1234-1234-123456789abc".into(),
        },
        mounts: vec![],
        routes: vec![],
        groups: vec![],
        stop_signal: libc::SIGTERM,
        limits: crate::model::Limits {
            cpu_millis: 1000,
            memory_bytes: 64 << 20,
            processes: 64,
        },
        secrets: vec![],
        sandbox: None,
        gpu_count: 0,
        open_stdin: false,
        tty: false,
    }
}

/// Round trips every trusted input together so future protocol edits cannot silently omit
/// a grant or limit.
#[test]
fn configuration_round_trips_disks_limits_routes_groups_secrets_and_policy() {
    use crate::model::{BlockMount, Filesystem, Network, Route, SecretFile};
    use mantissa_sandbox_policy::{
        RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
        RuntimeSandboxPolicy,
    };

    let mut configuration = configuration("true");
    configuration.mounts = vec![BlockMount {
        drive_id: "data-one".into(),
        serial: "9876543210".into(),
        filesystem: Filesystem::Xfs,
        filesystem_uuid: "87654321-4321-4321-4321-cba987654321".into(),
        target: "/data".into(),
        read_only: true,
        ownership: None,
    }];
    configuration.groups = vec![42, 5678];
    configuration.gpu_count = 2;
    configuration.stop_signal = libc::SIGUSR1;
    configuration.networks = vec![Network {
        mac: [2, 0, 0, 0, 0, 1],
        address: "192.0.2.2".parse().unwrap(),
        prefix: 24,
        mtu: 1280,
    }];
    configuration.routes = vec![Route {
        mac: [2, 0, 0, 0, 0, 1],
        destination: "0.0.0.0".parse().unwrap(),
        prefix: 0,
        gateway: Some("192.0.2.1".parse().unwrap()),
    }];
    configuration.secrets = vec![SecretFile {
        target: "/run/secrets/key".into(),
        bytes: b"private-file-contents".to_vec().into(),
        mode: 0o400,
        uid: 1234,
        gid: 5678,
    }];
    configuration.sandbox = Some(RuntimeSandboxPolicy {
        working_directory: Some("/".into()),
        filesystem: vec![
            RuntimeSandboxPathRule::file("/data/file", RuntimeSandboxAccessMode::Read),
            RuntimeSandboxPathRule::directory("/tmp", RuntimeSandboxAccessMode::ReadWrite)
                .optional(),
        ],
        network: RuntimeSandboxNetworkMode::Blocked,
    });

    crate::linux::validate(&configuration).unwrap();

    let mut message = capnp::message::Builder::new_default();
    crate::codec::put_configuration(message.init_root(), &configuration).unwrap();
    let decoded = crate::codec::configuration(message.get_root_as_reader().unwrap()).unwrap();

    assert_eq!(decoded, configuration);

    let diagnostic = format!("{configuration:?}");
    assert!(diagnostic.contains("[redacted]"));
    assert!(!diagnostic.contains("private-file-contents"));
}

/// A rejected configuration must leave the supervisor ready for a valid request.
#[tokio::test]
async fn rejected_configuration_never_changes_guest_state() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            let valid = configuration("true");
            let mut invalid = Vec::new();
            let mut request = valid.clone();
            request.limits.processes = 0;
            invalid.push(("zero process budget", request));

            let mut request = valid.clone();
            request.application.filesystem_uuid = "not-a-uuid".into();
            invalid.push(("invalid application filesystem UUID", request));

            let mut request = valid.clone();
            request.directory = "/work/../proc".into();
            invalid.push(("working directory containing a parent traversal", request));

            let mut request = valid.clone();
            request.environment.push((
                mantissa_sandbox_policy::MANTISSA_SANDBOX_POLICY_ENV_VAR.into(),
                "forged".into(),
            ));
            invalid.push(("forged sandbox policy environment", request));

            let mut request = valid.clone();
            request.secrets = vec![
                crate::model::SecretFile {
                    target: "/run/secret".into(),
                    bytes: vec![1].into(),
                    mode: 0o400,
                    uid: 0,
                    gid: 0,
                },
                crate::model::SecretFile {
                    target: "/run/secret/child".into(),
                    bytes: vec![2].into(),
                    mode: 0o400,
                    uid: 0,
                    gid: 0,
                },
            ];
            invalid.push(("overlapping secret destinations", request));

            let mut request = valid.clone();
            request.mounts = vec![crate::model::BlockMount {
                drive_id: "data".into(),
                serial: "9876543210".into(),
                filesystem: crate::model::Filesystem::Ext4,
                filesystem_uuid: valid.application.filesystem_uuid.clone(),
                target: "/tmp/hidden".into(),
                read_only: false,
                ownership: None,
            }];
            invalid.push(("persistent disk hidden by guest tmpfs", request));

            for (case, request) in invalid {
                assert!(
                    supervisor.configure(request).await.is_err(),
                    "accepted {case}"
                );
                assert_eq!(
                    supervisor.inspect().phase,
                    Phase::AwaitingConfiguration,
                    "rejected {case} changed the guest state"
                );
            }

            let mut sandboxed = valid.clone();
            sandboxed.sandbox = Some(Default::default());
            let error = supervisor
                .configure(sandboxed)
                .await
                .expect_err("guest without sandbox enforcement accepted a sandbox policy");

            assert_eq!(
                error.to_string(),
                "guest sandbox enforcement is unavailable"
            );
            assert_eq!(supervisor.inspect().phase, Phase::AwaitingConfiguration);

            supervisor.configure(valid).await.unwrap();

            assert_eq!(supervisor.inspect().phase, Phase::Configured);
        })
        .await;
}

/// Host decoders reject malformed guest replies before allocating their claimed output.
#[test]
fn untrusted_guest_replies_are_bounded_and_consistent() {
    use mantissa_protocol::guest as wire;

    let mut message = capnp::message::Builder::new_default();
    let mut status = message.init_root::<wire::status::Builder<'_>>();
    status.set_phase(wire::Phase::Running);
    status.set_pid(0);

    assert!(
        crate::codec::status(message.get_root_as_reader().unwrap()).is_err(),
        "running application reported no process ID"
    );

    let maximum_log_entries = 16;
    let mut message = capnp::message::Builder::new_default();
    message
        .init_root::<wire::log_batch::Builder<'_>>()
        .init_entries(maximum_log_entries + 1);

    assert!(
        crate::codec::logs(message.get_root_as_reader().unwrap()).is_err(),
        "accepted more than {maximum_log_entries} log entries"
    );

    let mut message = capnp::message::Builder::new_default();
    let mut logs = message.init_root::<wire::log_batch::Builder<'_>>();
    let next_cursor = 1;
    let entry_after_next_cursor = 9;
    logs.set_next_cursor(next_cursor);
    logs.init_entries(1)
        .get(0)
        .set_cursor(entry_after_next_cursor);

    assert!(
        crate::codec::logs(message.get_root_as_reader().unwrap()).is_err(),
        "accepted log entry {entry_after_next_cursor} beyond next cursor {next_cursor}"
    );

    let maximum_exec_output_bytes = 1024 * 1024;
    let mut message = capnp::message::Builder::new_default();
    message
        .init_root::<wire::exec_result::Builder<'_>>()
        .set_stdout(&vec![0; maximum_exec_output_bytes + 1]);

    assert!(
        crate::codec::exec(message.get_root_as_reader().unwrap()).is_err(),
        "accepted oversized exec output"
    );
}

/// Image stop signals apply to the tracked process instead of being replaced by a fixed
/// SIGTERM.
#[tokio::test]
async fn configured_stop_signal_is_used_for_the_main_process() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            let mut configuration = configuration(
                r#"
trap 'exit 27' USR1
printf ready
while true
do
    sleep 1
done
"#,
            );
            configuration.stop_signal = libc::SIGUSR1;
            supervisor.configure(configuration).await.unwrap();

            supervisor.start().await.unwrap();
            supervisor.logs(0, true).await.unwrap();
            let stopped = supervisor.stop(Duration::from_secs(2)).await.unwrap();

            assert_eq!(stopped.exit_code, 27);
        })
        .await;
}

/// Connects the host client to the real guest RPC server over an in-memory stream.
async fn connect(
    supervisor: Supervisor,
    actual: Identity,
    expected: &Identity,
) -> anyhow::Result<Client> {
    let (host, guest) = tokio::io::duplex(4096);
    tokio::task::spawn_local(async move {
        let _ = crate::serve(guest, actual, supervisor).await;
    });

    Client::over_stream(host, expected).await
}

/// A stale host cannot configure a boot with another launch, protocol, or build.
#[tokio::test]
async fn handshake_rejects_each_identity_mismatch_and_allows_reconnect() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            let identity = Identity::for_build("a".repeat(64), "test-launch".into());

            assert_ne!(identity.build, crate::BUILD);

            let mismatches = [
                (
                    "protocol",
                    Identity {
                        protocol: "unsupported".into(),
                        ..identity.clone()
                    },
                ),
                (
                    "build",
                    Identity {
                        build: "b".repeat(64),
                        ..identity.clone()
                    },
                ),
                (
                    "launch",
                    Identity {
                        launch: "another-launch".into(),
                        ..identity.clone()
                    },
                ),
            ];

            for (field, expected) in mismatches {
                assert!(
                    connect(supervisor.clone(), identity.clone(), &expected)
                        .await
                        .is_err(),
                    "handshake accepted a mismatched {field}"
                );
            }

            let mut incompatible = identity.clone();
            incompatible.protocol = "unsupported".into();

            assert!(
                connect(supervisor.clone(), incompatible, &identity)
                    .await
                    .is_err()
            );

            let client = connect(supervisor, identity.clone(), &identity)
                .await
                .unwrap();

            assert_eq!(
                client.inspect().await.unwrap().phase,
                Phase::AwaitingConfiguration
            );
            assert!(client.start().await.is_err());
        })
        .await;
}

/// Rejected requests preserve the live session, and a new connection sees the
/// same workload after the first host connection disappears.
#[tokio::test]
async fn workload_lifecycle_exec_logs_and_reconnect() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            let identity = Identity::for_build("a".repeat(64), "test-launch".into());
            let client = connect(supervisor.clone(), identity.clone(), &identity)
                .await
                .unwrap();
            let config = configuration(
                r#"
printf '%s\n' "$GREETING"
exec sleep 60
"#,
            );

            client.configure(&config).await.unwrap();
            client.configure(&config).await.unwrap();

            assert!(client.configure(&configuration("exit 1")).await.is_err());

            let started = client.start().await.unwrap();

            assert_eq!(started.phase, Phase::Running);
            assert_eq!(client.start().await.unwrap(), started);

            let batch = client.logs(0, true).await.unwrap();

            assert_eq!(batch.entries[0].bytes, b"guest ready\n");
            drop(client);

            let client = connect(supervisor, identity.clone(), &identity)
                .await
                .unwrap();

            assert_eq!(client.inspect().await.unwrap(), started);

            let output = client
                .exec(
                    &[
                        "/bin/sh".into(),
                        "-c".into(),
                        r#"
printf '%s' "$GREETING"
printf error >&2
exit 7
"#
                        .into(),
                    ],
                    Duration::from_secs(2),
                )
                .await
                .unwrap();

            assert_eq!(output.exit_code, 7);
            assert_eq!(output.stdout, b"guest ready");
            assert_eq!(output.stderr, b"error");
            assert!(!output.timed_out);

            let stopped = client.stop(Duration::from_secs(1)).await.unwrap();

            assert_eq!(stopped.phase, Phase::Exited);
            assert_eq!(client.stop(Duration::ZERO).await.unwrap(), stopped);
            assert_eq!(client.start().await.unwrap(), stopped);
            assert!(
                client
                    .exec(&["true".into()], Duration::from_secs(1))
                    .await
                    .is_err()
            );

            let end = client.logs(batch.next_cursor, true).await.unwrap();

            assert!(end.finished);
        })
        .await;
}

/// Exec deadlines terminate shell descendants and retain bounded output without
/// blocking when the host does not consume it while the command runs.
#[tokio::test]
async fn exec_deadline_and_output_limits() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            supervisor
                .configure(configuration("exec sleep 60"))
                .await
                .unwrap();
            supervisor.start().await.unwrap();

            let maximum_output_bytes = 1024 * 1024;
            let emitted_output_bytes = maximum_output_bytes + 4096;
            let command = vec![
                "/bin/sh".into(),
                "-c".into(),
                format!("head -c {emitted_output_bytes} /dev/zero"),
            ];
            let output = supervisor
                .exec(command, Duration::from_secs(5))
                .await
                .unwrap();

            assert!(!output.timed_out);
            assert!(output.truncated);
            assert_eq!(output.stdout.len(), maximum_output_bytes);

            let command = vec!["/bin/sh".into(), "-c".into(), "sleep 60 & wait".into()];
            let output = supervisor
                .exec(command, Duration::from_millis(25))
                .await
                .unwrap();

            assert!(output.timed_out);
            assert_eq!(supervisor.inspect().phase, Phase::Running);

            supervisor.stop(Duration::ZERO).await.unwrap();
        })
        .await;
}

/// Closing an exec connection releases its process group while control stays available.
#[tokio::test]
async fn disconnected_exec_leaves_the_workload_running() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let directory = tempfile::tempdir().unwrap();
            let pid_file = directory.path().join("exec-pid");
            let supervisor = Supervisor::for_test().unwrap();
            let identity = Identity::for_build(crate::BUILD, "cancellation-test".into());
            let control = connect(supervisor.clone(), identity.clone(), &identity)
                .await
                .unwrap();
            control
                .configure(&configuration("exec sleep 60"))
                .await
                .unwrap();
            let running = control.start().await.unwrap();
            let exec_client = connect(supervisor, identity.clone(), &identity)
                .await
                .unwrap();
            let command = vec![
                "/bin/sh".to_owned(),
                "-c".to_owned(),
                "printf '%s\\n' \"$$\" > \"$1\"\nexec sleep 60".to_owned(),
                "sh".to_owned(),
                pid_file.to_str().unwrap().to_owned(),
            ];

            let request = tokio::task::spawn_local(async move {
                exec_client.exec(&command, Duration::from_secs(60)).await
            });
            let pid = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if let Ok(value) = std::fs::read_to_string(&pid_file)
                        && let Ok(pid) = value.trim().parse::<libc::pid_t>()
                    {
                        return pid;
                    }

                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("exec started");
            request.abort();
            assert!(request.await.unwrap_err().is_cancelled());

            tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    if unsafe { libc::kill(pid, 0) } == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
                    {
                        break;
                    }

                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .expect("exec reaped after disconnect");

            assert_eq!(control.inspect().await.unwrap(), running);
            control.stop(Duration::from_millis(100)).await.unwrap();
        })
        .await;
}

/// Dropping the stop waiter cannot cancel escalation for a workload that ignores
/// SIGTERM, and no new exec can start while that shutdown is in progress.
#[tokio::test]
async fn stop_survives_cancellation_and_escalates_to_kill() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            supervisor
                .configure(configuration(
                    r#"
trap '' TERM
printf ready
exec sleep 60
"#,
                ))
                .await
                .unwrap();
            supervisor.start().await.unwrap();
            let ready = supervisor.logs(0, true).await.unwrap();

            let mut stop = Box::pin(supervisor.stop(Duration::from_millis(25)));

            assert!(futures::poll!(stop.as_mut()).is_pending());
            drop(stop);

            tokio::time::timeout(Duration::from_secs(2), async {
                while supervisor.inspect().phase == Phase::Running {
                    tokio::task::yield_now().await;
                }

                assert!(
                    supervisor
                        .exec(vec!["true".into()], Duration::from_secs(1))
                        .await
                        .is_err()
                );

                let end = supervisor.logs(ready.next_cursor, true).await.unwrap();
                assert!(end.finished);
            })
            .await
            .unwrap();

            let stopped = supervisor.stop(Duration::ZERO).await.unwrap();

            assert_eq!(stopped.phase, Phase::Exited);
            assert_eq!(stopped.exit_code, 128 + libc::SIGKILL);
        })
        .await;
}

/// Stopping an unused boot is terminal and must also finish log followers.
#[tokio::test]
async fn stopped_guest_cannot_be_configured_later() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();

            assert_eq!(
                supervisor.stop(Duration::ZERO).await.unwrap().phase,
                Phase::Exited
            );
            assert!(supervisor.configure(configuration("exit 0")).await.is_err());
            assert!(supervisor.logs(0, true).await.unwrap().finished);
        })
        .await;
}

/// A payload that exits on its own keeps its exit code and final output, and a
/// repeated start cannot accidentally launch the same workload again.
#[tokio::test]
async fn natural_exit_is_retained_after_log_drain() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            supervisor
                .configure(configuration("printf finished\nexit 23"))
                .await
                .unwrap();

            supervisor.start().await.unwrap();

            let mut cursor = 0;
            let mut bytes = Vec::new();

            loop {
                let batch = supervisor.logs(cursor, true).await.unwrap();
                cursor = batch.next_cursor;

                for entry in batch.entries {
                    bytes.extend(entry.bytes);
                }

                if batch.finished {
                    break;
                }
            }

            let stopped = supervisor.stop(Duration::ZERO).await.unwrap();

            assert_eq!(bytes, b"finished");
            assert_eq!(stopped.phase, Phase::Exited);
            assert_eq!(stopped.exit_code, 23);
            assert_eq!(supervisor.start().await.unwrap(), stopped);
        })
        .await;
}

/// Ambiguous boot identity must fail before the agent exposes its controller.
#[test]
fn rejects_ambiguous_launch_identity() {
    assert!(crate::linux::launch_identity("console=ttyS0").is_err());
    assert!(crate::linux::launch_identity("mantissa.launch=a mantissa.launch=b").is_err());
    assert!(crate::linux::launch_identity("mantissa.launch=").is_err());
    assert_eq!(
        crate::linux::launch_identity("quiet mantissa.launch=abc-123").unwrap(),
        "abc-123"
    );
}

/// Backing-file renames and hard links must retain the virtio serial expected by this
/// boot.
#[test]
fn drive_serial_follows_backing_file_metadata() {
    let directory = tempfile::tempdir().unwrap();
    let original = directory.path().join("disk");
    let linked = directory.path().join("linked");
    let file = std::fs::File::create(&original).unwrap();
    let serial = crate::drive_serial(&file).unwrap();
    std::fs::hard_link(&original, &linked).unwrap();
    let linked = std::fs::File::open(linked).unwrap();

    assert_eq!(serial, crate::drive_serial(&linked).unwrap());
    assert!(!serial.is_empty() && serial.len() <= 20);
    assert!(serial.bytes().all(|byte| byte.is_ascii_digit()));
}

/// Truncated Firecracker serials remain usable when filesystem UUIDs distinguish the
/// attachments.
#[test]
fn disk_identities_use_serial_and_uuid_together() {
    let mut configuration = configuration("true");
    configuration.mounts = vec![crate::model::BlockMount {
        drive_id: "data".into(),
        serial: configuration.application.serial.clone(),
        filesystem: crate::model::Filesystem::Ext4,
        filesystem_uuid: "87654321-4321-4321-4321-cba987654321".into(),
        target: "/data".into(),
        read_only: false,
        ownership: None,
    }];

    assert!(crate::linux::validate(&configuration).is_ok());

    configuration.mounts[0].filesystem_uuid = configuration.application.filesystem_uuid.clone();

    assert!(crate::linux::validate(&configuration).is_err());
}

/// Preserves pipe selection, permits one command per ID, and reports exit after stdin EOF.
#[tokio::test]
async fn streamed_exec_preserves_pipes_and_reports_exit_after_eof() -> anyhow::Result<()> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test()?;
            let identity = Identity::for_build(crate::BUILD, "streamed-pipes".into());
            let control = connect(supervisor.clone(), identity.clone(), &identity).await?;
            control.configure(&configuration("exec sleep 60")).await?;
            let running = control.start().await?;
            let client = connect(supervisor, identity.clone(), &identity).await?;
            let options = crate::model::StreamExecRequest {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "cat\nprintf hidden >&2\nexit 7".into(),
                ],
                stdin: true,
                stdout: true,
                stderr: false,
                terminal: None,
            };

            let id = uuid::Uuid::new_v4();
            let stream = client.exec_stream(id, &options).await?;
            assert!(client.exec_stream(id, &options).await.is_err());

            tokio::time::timeout(Duration::from_secs(2), async {
                let input = b"bytes sent on stdin\n";
                stream.input.write(input).await?;
                stream.input.close_input().await?;

                let mut output = Vec::new();
                while let Some(chunk) = stream.read().await? {
                    assert_eq!(chunk.output, crate::model::ExecOutput::Stdout);
                    output.extend(chunk.bytes);
                }

                assert_eq!(output, input);
                assert_eq!(stream.wait().await?, 7);

                Ok::<_, anyhow::Error>(())
            })
            .await??;

            assert_eq!(control.inspect().await?, running);

            control.stop(Duration::ZERO).await?;
            Ok(())
        })
        .await
}

/// Check the default terminal type, live resize and canonical EOF without closing output.
#[tokio::test]
async fn streamed_exec_resizes_terminal_and_preserves_output_on_eof() -> anyhow::Result<()> {
    use crate::model::{ExecOutput, StreamExecRequest, TerminalSize};

    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test()?;
            let identity = Identity::for_build(crate::BUILD, "streamed-terminal".into());
            let client = connect(supervisor, identity.clone(), &identity).await?;
            client.configure(&configuration("exec sleep 60")).await?;
            client.start().await?;

            let options = StreamExecRequest {
                command: vec![
                    "/bin/sh".into(),
                    "-c".into(),
                    "stty -echo\nprintf '%s ready\\n' \"$TERM\"\nread -r line\nstty size >&2\ncat"
                        .into(),
                ],
                stdin: true,
                stdout: true,
                stderr: true,
                terminal: Some(TerminalSize {
                    width: 91,
                    height: 31,
                }),
            };
            let stream = client.exec_stream(uuid::Uuid::new_v4(), &options).await?;

            tokio::time::timeout(Duration::from_secs(2), async {
                let mut output = Vec::new();
                while !output.ends_with(b"ready\r\n") {
                    let chunk = stream.read().await?.expect("terminal closed before ready");
                    assert_eq!(chunk.output, ExecOutput::Terminal);
                    output.extend(chunk.bytes);
                }

                assert_eq!(output, b"xterm ready\r\n");

                stream
                    .input
                    .resize(TerminalSize {
                        width: 123,
                        height: 43,
                    })
                    .await?;
                stream.input.write(b"read the size\n").await?;
                stream.input.close_input().await?;

                let mut output = Vec::new();
                while let Some(chunk) = stream.read().await? {
                    assert_eq!(chunk.output, ExecOutput::Terminal);
                    output.extend(chunk.bytes);
                }

                assert_eq!(output, b"43 123\r\n");
                assert_eq!(stream.wait().await?, 0);

                Ok::<_, anyhow::Error>(())
            })
            .await??;

            client.stop(Duration::ZERO).await?;
            Ok(())
        })
        .await
}

/// Keeps the same main process and stdin across attachments until a caller sends EOF.
#[tokio::test]
async fn main_process_attach_preserves_stdin_across_disconnect() -> anyhow::Result<()> {
    use anyhow::Context;

    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test()?;
            let identity = Identity::for_build(crate::BUILD, "attach-pipes".into());
            let control = connect(supervisor.clone(), identity.clone(), &identity).await?;
            let mut configuration = configuration("printf 'before attach\\n'\nexec cat");
            configuration.open_stdin = true;

            control.configure(&configuration).await?;
            let running = control.start().await?;
            let first = connect(supervisor, identity.clone(), &identity).await?;

            tokio::time::timeout(Duration::from_secs(3), async {
                let initial = control.logs(0, true).await?;
                let attachment = first.attach(true).await?;
                assert_eq!(attachment.cursor, initial.next_cursor);
                assert!(!attachment.tty);
                assert!(
                    control.attach(true).await.is_err(),
                    "accepted a second stdin writer"
                );

                let observer = control.attach(false).await?;
                assert!(
                    observer
                        .input
                        .write(b"observer cannot write\n")
                        .await
                        .is_err()
                );

                attachment.input.write(b"first attachment\n").await?;
                let mut output = Vec::new();
                let mut cursor = attachment.cursor;
                while !output.ends_with(b"first attachment\n") {
                    let batch = control.logs(cursor, true).await?;
                    cursor = batch.next_cursor;
                    output.extend(batch.entries.into_iter().flat_map(|entry| entry.bytes));
                }

                drop(first);
                let second = loop {
                    if let Ok(attachment) = control.attach(true).await {
                        break attachment;
                    }

                    tokio::task::yield_now().await;
                };
                assert_eq!(control.inspect().await?, running);
                assert_eq!(second.cursor, cursor);

                second.input.write(b"second attachment\n").await?;
                second.input.close_input().await?;
                let mut output = Vec::new();
                let mut cursor = second.cursor;
                loop {
                    let batch = control.logs(cursor, true).await?;
                    cursor = batch.next_cursor;
                    output.extend(batch.entries.into_iter().flat_map(|entry| entry.bytes));
                    if batch.finished {
                        break;
                    }
                }

                assert_eq!(output, b"second attachment\n");
                assert!(
                    control.attach(true).await.is_err(),
                    "reopened stdin after EOF"
                );

                Ok::<_, anyhow::Error>(())
            })
            .await
            .context("attach did not preserve the workload's stdin and output")??;

            control.stop(Duration::ZERO).await?;
            Ok(())
        })
        .await
}

/// Bounds retained descriptors when a caller keeps exec input capabilities after their commands exit.
#[tokio::test]
async fn exec_input_capabilities_hold_guest_capacity_until_released() -> anyhow::Result<()> {
    use crate::model::StreamExecRequest;
    use crate::supervisor::MAX_EXECS;

    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test()?;
            let identity = Identity::for_build(crate::BUILD, "retained-exec-input".into());
            let client = connect(supervisor, identity.clone(), &identity).await?;
            client.configure(&configuration("exec sleep 60")).await?;
            client.start().await?;

            let options = StreamExecRequest {
                command: vec!["/bin/true".into()],
                stdin: true,
                stdout: false,
                stderr: false,
                terminal: None,
            };
            let mut inputs = Vec::new();
            tokio::time::timeout(Duration::from_secs(3), async {
                for _ in 0..MAX_EXECS {
                    let stream = client.exec_stream(uuid::Uuid::new_v4(), &options).await?;
                    assert_eq!(stream.wait().await?, 0);

                    inputs.push(stream.input);
                }

                let next = client.exec_stream(uuid::Uuid::new_v4(), &options).await;
                assert!(
                    next.is_err(),
                    "retained input should still count against guest capacity"
                );

                drop(inputs.pop());
                let stream = loop {
                    if let Ok(stream) = client.exec_stream(uuid::Uuid::new_v4(), &options).await {
                        break stream;
                    }

                    tokio::task::yield_now().await;
                };
                assert_eq!(stream.wait().await?, 0);

                Ok::<_, anyhow::Error>(())
            })
            .await??;

            client.stop(Duration::ZERO).await?;
            Ok(())
        })
        .await
}

/// Start and exec must grant the same GPU files without changing the
/// workspace, network restrictions or access to other devices.
#[test]
fn sandboxed_gpu_commands_use_only_the_assigned_devices() -> anyhow::Result<()> {
    use mantissa_sandbox_policy::{
        MANTISSA_SANDBOX_HELPER_PATH, MANTISSA_SANDBOX_POLICY_ENV_VAR, NvidiaComputeDevices,
        RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
        RuntimeSandboxPolicy,
    };

    let read = RuntimeSandboxAccessMode::Read;
    let read_write = RuntimeSandboxAccessMode::ReadWrite;
    let mut request = configuration("run-inference");
    request.directory = "/workspace".into();
    request
        .environment
        .push(("NVIDIA_VISIBLE_DEVICES".into(), "all".into()));

    let mut policy = RuntimeSandboxPolicy {
        working_directory: Some("/workspace".into()),
        filesystem: vec![RuntimeSandboxPathRule::directory("/workspace", read_write)],
        network: RuntimeSandboxNetworkMode::Blocked,
    };
    let mut expected = policy.clone();
    crate::linux::grant_gpu_access(&mut policy, &crate::linux::assigned_devices(0)?);
    assert_eq!(policy, expected, "CPU workload gained driver permissions");

    request.gpu_count = 2;
    let devices = NvidiaComputeDevices::from_minors(&[2, 7]);
    crate::linux::grant_gpu_access(&mut policy, &devices);
    request.sandbox = Some(policy);
    request.validate()?;

    expected.filesystem.extend([
        RuntimeSandboxPathRule::directory("/mantissa-nvidia", read),
        RuntimeSandboxPathRule::directory("/proc/driver/nvidia/gpus", read),
        RuntimeSandboxPathRule::file("/dev/nvidia2", read_write),
        RuntimeSandboxPathRule::file("/dev/nvidia7", read_write),
        RuntimeSandboxPathRule::file("/dev/nvidiactl", read_write),
        RuntimeSandboxPathRule::file("/dev/nvidia-uvm", read_write),
        RuntimeSandboxPathRule::file("/proc/driver/nvidia/params", read),
        RuntimeSandboxPathRule::file("/proc/devices", read),
    ]);

    let exec = vec!["nvidia-smi".into(), "-L".into()];
    for arguments in [&request.command, &exec] {
        let command = crate::linux::command(arguments, &request, true)?;
        assert_eq!(command.get_program(), MANTISSA_SANDBOX_HELPER_PATH);

        let encoded = command
            .get_envs()
            .find(|(key, _)| *key == MANTISSA_SANDBOX_POLICY_ENV_VAR)
            .and_then(|(_, value)| value?.to_str())
            .expect("missing sandbox policy");
        let actual = RuntimeSandboxPolicy::decode_env_value(encoded)?;
        assert_eq!(actual, expected, "wrong sandbox policy for {arguments:?}");
    }

    Ok(())
}

/// Only GPU workloads see driver tools and libraries. CUDA applications
/// retain their own runtime and framework search paths for start and exec.
#[test]
fn gpu_process_paths_preserve_the_application_environment() -> anyhow::Result<()> {
    let mut request = configuration("true");
    request
        .environment
        .push(("LD_LIBRARY_PATH".into(), "/opt/cuda/lib64".into()));

    for (count, path, libraries) in [
        (0, "/bin:/usr/bin", "/opt/cuda/lib64"),
        (
            1,
            "/mantissa-nvidia:/bin:/usr/bin",
            "/mantissa-nvidia:/opt/cuda/lib64",
        ),
    ] {
        request.gpu_count = count;
        let command = crate::linux::command(&request.command, &request, true)?;
        let environment: std::collections::BTreeMap<_, _> = command.get_envs().collect();

        for (key, expected) in [("PATH", path), ("LD_LIBRARY_PATH", libraries)] {
            let actual = environment[std::ffi::OsStr::new(key)].and_then(|value| value.to_str());
            assert_eq!(actual, Some(expected), "wrong {key} with {count} GPUs");
        }
    }

    Ok(())
}
