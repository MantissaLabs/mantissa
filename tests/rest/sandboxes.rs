use crate::common;
use crate::common::convergence::wait_until;
use crate::common::testkit::vfio_gpu_worker;
use crate::harness::{RestTestHarness, RestTestListener};
use crate::tasks::{
    RestWebSocket, StaticTaskStreamsRuntimeBackend, close_input_message, connect_websocket,
    event_data, fill_stdin, next_websocket_json, runtime_handle, seeded_task_value,
};
use axum::http::{Method, StatusCode};
use futures::{SinkExt, StreamExt};
use mantissa::runtime::types::{
    RuntimeExecInput, RuntimeExecOptions, RuntimeLogFrame, RuntimeLogStream,
};
use mantissa::workload::model::{IsolationMode, WorkloadOwner, WorkloadPhase};
use mantissa_store::uuid_key::UuidKey;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio_tungstenite::{
    MaybeTlsStream, connect_async,
    tungstenite::{Error, Message, protocol::frame::coding::CloseCode},
};
use uuid::Uuid;

// The HTTP facade must preserve the GPU assignment across retries and exec,
// and close command input before waiting for a command that reads until EOF.
local_test!(rest_sandbox_lifecycle, {
    let harness = RestTestHarness::new_with_runtime_backend(vfio_gpu_worker()).await;
    let request = json!({
        "request_id": Uuid::new_v4(),
        "execution_platform": "microvm",
        "image": "busybox:1.37.0",
        "resources": {
            "cpu_millis": 250,
            "memory_mb": 128,
            "gpu": {
                "count": 1,
                "model": "H100",
                "min_memory": "70GiB",
                "min_compute_capability": "9.0"
            }
        }
    });

    let (status, created) = harness
        .json_request(Method::POST, "/v1/sandboxes", true, Some(request.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    assert_eq!(created["resources"], request["resources"]);
    assert_eq!(created["gpu_device_ids"], json!(["vfio:0000:03:00.0"]));

    let id = created["id"].as_str().expect("assigned sandbox ID");
    let path = format!("/v1/sandboxes/{id}");

    let (status, replayed) = harness
        .json_request(Method::POST, "/v1/sandboxes", true, Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["id"], id);
    assert_eq!(replayed["expires_at"], created["expires_at"]);
    assert_eq!(replayed["gpu_device_ids"], created["gpu_device_ids"]);

    let ready = wait_until(
        Duration::from_secs(10),
        Duration::from_millis(50),
        || async {
            let (_, current) = harness.json_request(Method::GET, &path, true, None).await;
            current["state"] == "ready"
        },
    )
    .await;
    assert!(ready, "worker never accepted commands");

    let command = json!({
        "command": ["cat"],
        "stdin_base64": "aGVsbG8K"
    });
    let (status, output) = tokio::time::timeout(
        Duration::from_secs(10),
        harness.json_request(Method::POST, &format!("{path}/exec"), true, Some(command)),
    )
    .await
    .expect("exec did not finish after stdin closed");
    assert_eq!(status, StatusCode::OK, "{output}");
    assert_eq!(output["exit_code"], 0);
    assert_eq!(output["truncated"], false);

    let (status, current) = harness.json_request(Method::GET, &path, true, None).await;
    assert_eq!(status, StatusCode::OK, "{current}");
    assert_eq!(current["gpu_device_ids"], created["gpu_device_ids"]);

    let (status, stopped) = harness
        .json_request(Method::POST, &format!("{path}/terminate"), true, None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{stopped}");
    assert_eq!(stopped["state"], "stopping");
});

// The daemon owns the network policy and the worker selects GPU devices.
local_test!(rest_sandbox_rejects_policy_overrides, {
    let harness = RestTestHarness::new().await;
    let request = json!({
        "request_id": Uuid::new_v4(),
        "execution_platform": "oci",
        "image": "busybox:1.37.0",
        "resources": {
            "cpu_millis": 250,
            "memory_mb": 128
        }
    });

    for (field, value) in [
        ("network", json!("allow_all")),
        ("gpu_device_ids", json!(["GPU-abc"])),
    ] {
        let mut invalid = request.clone();
        invalid[field] = value;

        let (status, body) = harness
            .json_request(Method::POST, "/v1/sandboxes", true, Some(invalid))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field} returned {body}");
    }
});

/// Give the worker a running sandbox and a matching runtime with a shell prompt.
async fn seed_workspace(
    harness: &RestTestHarness,
    backend: &StaticTaskStreamsRuntimeBackend,
    expires_at: u64,
) -> Uuid {
    let id = Uuid::new_v4();
    let mut task = seeded_task_value(id, harness.node_id, "workspace", WorkloadPhase::Running);
    task.owner = Some(WorkloadOwner::Sandbox { expires_at });
    task.isolation_mode = IsolationMode::Sandboxed;

    let launch = format!("{id}:{}:{}", task.task_epoch, task.launch_attempt);
    backend.labels.lock().await.insert(
        runtime_handle(id),
        [("mantissa.sandbox_launch".into(), launch)].into(),
    );
    backend
        .seed_frames(
            id,
            vec![RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: b"shell ready".to_vec(),
            }],
        )
        .await;

    harness
        .node()
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(id), task.into())
        .await
        .expect("seed sandbox");

    id
}

// A terminal must forward its initial size and preserve resize order relative to input.
local_test!(rest_sandbox_terminal_streams_console_and_resizes, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let id = seed_workspace(&harness, &backend, u64::MAX).await;

    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/sandboxes/{id}/terminal?width=112&height=28"));
    let (mut socket, response) = connect_websocket(url, &harness.rest_token).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);

    let frame = next_websocket_json(&mut socket).await;
    assert_eq!(frame["stream"], "console", "{frame}");
    assert_eq!(event_data(&frame), b"shell ready");
    assert_eq!(
        backend.exec_calls.lock().await.as_slice(),
        [(
            runtime_handle(id),
            RuntimeExecOptions {
                command: vec!["/bin/sh".into()],
                interrupt_on_disconnect: true,
                tty: true,
                tty_width: Some(112),
                tty_height: Some(28),
                ..Default::default()
            },
        )]
    );

    // A malformed message must leave the session usable for valid input.
    socket
        .send(Message::text("invalid"))
        .await
        .expect("send invalid input");
    let error = next_websocket_json(&mut socket).await;
    assert_eq!(error["type"], "error", "{error}");

    let resize = json!({
        "type": "resize",
        "width": 140,
        "height": 45
    });
    socket
        .send(Message::text(resize.to_string()))
        .await
        .expect("resize terminal");
    socket
        .send(Message::binary(b"stty size\r".as_slice()))
        .await
        .expect("send command");
    socket
        .send(close_input_message())
        .await
        .expect("close terminal input");

    let events = [
        next_websocket_json(&mut socket).await,
        next_websocket_json(&mut socket).await,
    ];
    assert!(
        events.iter().any(|event| event["type"] == "end"),
        "{events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| event["type"] == "result" && event["exit_code"] == 0),
        "{events:?}"
    );
    assert!(matches!(
        socket.next().await,
        Some(Ok(Message::Close(_))) | None
    ));
    assert_eq!(
        backend.inputs.lock().await[&runtime_handle(id)],
        [
            RuntimeExecInput::Resize {
                width: 140,
                height: 45
            },
            RuntimeExecInput::Data(b"stty size\r".to_vec()),
        ]
    );

    listener.shutdown().await;
});

// Releasing the terminal must cancel the runtime without sending stdin EOF.
local_test!(rest_sandbox_disconnect_releases_idle_terminal, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let id = seed_workspace(&harness, &backend, u64::MAX).await;

    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/sandboxes/{id}/terminal"));
    let (mut socket, _) = connect_websocket(url, &harness.rest_token).await;

    let frame = next_websocket_json(&mut socket).await;
    assert_eq!(frame["stream"], "console", "{frame}");
    assert_eq!(event_data(&frame), b"shell ready");
    drop(socket);

    backend.expect_disconnect(id).await;
    listener.shutdown().await;
});

// A shell that never reads stdin must release the terminal and notify the client.
local_test!(rest_sandbox_disconnect_with_blocked_input, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::with_paused_input());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let id = seed_workspace(&harness, &backend, u64::MAX).await;
    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/sandboxes/{id}/terminal"));
    let (mut socket, _) = connect_websocket(url, &harness.rest_token).await;

    let frame = next_websocket_json(&mut socket).await;
    assert_eq!(event_data(&frame), b"shell ready");
    fill_stdin(&mut socket).await;

    let message = tokio::time::timeout(Duration::from_secs(10), socket.next())
        .await
        .expect("terminal kept accepting input without a reader");
    let Some(Ok(Message::Close(Some(frame)))) = message else {
        panic!("expected the terminal to report a stalled write, got {message:?}");
    };
    assert_eq!(frame.code, CloseCode::Again);

    backend.expect_disconnect(id).await;
    listener.shutdown().await;
});

/// Leave one terminal frame partially written so the test controls when the
/// client disconnects without depending on a sleep or the runtime's speed.
async fn terminal_with_blocked_output(
    harness: &RestTestHarness,
    backend: &StaticTaskStreamsRuntimeBackend,
) -> (Uuid, RestTestListener, RestWebSocket) {
    let id = seed_workspace(harness, backend, u64::MAX).await;

    // A single frame larger than the socket buffers keeps the writer busy.
    backend
        .seed_frames(
            id,
            vec![RuntimeLogFrame {
                stream: RuntimeLogStream::Console,
                message: vec![b'x'; 4 * 1024 * 1024],
            }],
        )
        .await;

    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/sandboxes/{id}/terminal"));
    let (socket, _) = connect_websocket(url, &harness.rest_token).await;
    let MaybeTlsStream::Plain(tcp) = socket.get_ref() else {
        panic!("expected a plain WebSocket");
    };

    // Wait for output to reach the client without consuming it.
    let bytes = tokio::time::timeout(Duration::from_secs(5), tcp.peek(&mut [0]))
        .await
        .expect("terminal never wrote output")
        .expect("peek terminal output");
    assert_eq!(bytes, 1);

    (id, listener, socket)
}

// A client can close its terminal without draining a blocked output frame.
local_test!(rest_sandbox_disconnect_with_blocked_output, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let (id, listener, mut socket) = terminal_with_blocked_output(&harness, &backend).await;

    socket
        .send(Message::Close(None))
        .await
        .expect("close terminal");

    tokio::time::timeout(Duration::from_secs(2), backend.expect_disconnect(id))
        .await
        .expect("terminal waited for the blocked output write");

    drop(socket);
    listener.shutdown().await;
});

// A connected client that stops reading must eventually release the shell.
local_test!(rest_sandbox_stalled_output_releases_terminal, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let (id, listener, socket) = terminal_with_blocked_output(&harness, &backend).await;

    backend.expect_disconnect(id).await;

    drop(socket);
    listener.shutdown().await;
});

// A WebSocket upgrade must never bypass authentication or sandbox admission.
local_test!(rest_sandbox_terminal_rejects_invalid_access, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let id = seed_workspace(&harness, &backend, u64::MAX).await;
    let expired = seed_workspace(&harness, &backend, 1).await;
    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/sandboxes/{id}/terminal"));
    let result = connect_async(url.clone()).await;
    assert!(
        matches!(result, Err(Error::Http(reply)) if reply.status() == StatusCode::UNAUTHORIZED)
    );

    for (url, reason) in [
        (format!("{url}?shell=/mantissa-sandbox-init"), "reserved"),
        (
            listener.ws_url(&format!("/v1/sandboxes/{expired}/terminal")),
            "not ready",
        ),
    ] {
        let (mut socket, _) = connect_websocket(url, &harness.rest_token).await;
        let error = next_websocket_json(&mut socket).await;
        assert_eq!(error["type"], "error", "{error}");
        assert!(
            error["message"].as_str().unwrap().contains(reason),
            "{error}"
        );
        assert!(matches!(
            socket.next().await,
            Some(Ok(Message::Close(_))) | None
        ));
    }

    assert!(backend.exec_calls.lock().await.is_empty());
    listener.shutdown().await;
});
