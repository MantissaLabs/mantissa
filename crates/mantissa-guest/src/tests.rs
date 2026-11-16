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
    }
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

            for field in 0..3 {
                let mut expected = identity.clone();
                match field {
                    0 => expected.protocol.push('x'),
                    1 => expected.build.push('x'),
                    _ => expected.launch.push('x'),
                }

                assert!(
                    connect(supervisor.clone(), identity.clone(), &expected)
                        .await
                        .is_err()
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
            let config = configuration("printf '%s\\n' \"$GREETING\"; exec sleep 60");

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
                        "printf '%s' \"$GREETING\"; printf error >&2; exit 7".into(),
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

            let command = vec![
                "/bin/sh".into(),
                "-c".into(),
                "head -c 1200000 /dev/zero".into(),
            ];
            let output = supervisor
                .exec(command, Duration::from_secs(5))
                .await
                .unwrap();

            assert!(!output.timed_out);
            assert!(output.truncated);
            assert_eq!(output.stdout.len(), 1024 * 1024);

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

/// Dropping the stop waiter cannot cancel escalation for a workload that ignores
/// SIGTERM, and no new exec can start while that shutdown is in progress.
#[tokio::test]
async fn stop_survives_cancellation_and_escalates_to_kill() {
    tokio::task::LocalSet::new()
        .run_until(async {
            let supervisor = Supervisor::for_test().unwrap();
            supervisor
                .configure(configuration("trap '' TERM; printf ready; exec sleep 60"))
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
                .configure(configuration("printf finished; exit 23"))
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
