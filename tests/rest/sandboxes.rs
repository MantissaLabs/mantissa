use crate::common;
use crate::common::convergence::wait_until;
use crate::harness::RestTestHarness;
use axum::http::{Method, StatusCode};
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

// The HTTP facade must keep the original assignment and close command input
// before waiting for a command that reads until EOF.
local_test!(rest_sandbox_lifecycle, {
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

    let (status, created) = harness
        .json_request(Method::POST, "/v1/sandboxes", true, Some(request.clone()))
        .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let id = created["id"].as_str().expect("assigned sandbox ID");
    let path = format!("/v1/sandboxes/{id}");

    let (status, replayed) = harness
        .json_request(Method::POST, "/v1/sandboxes", true, Some(request))
        .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["id"], id);
    assert_eq!(replayed["expires_at"], created["expires_at"]);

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

    let (status, stopped) = harness
        .json_request(Method::POST, &format!("{path}/terminate"), true, None)
        .await;
    assert_eq!(status, StatusCode::ACCEPTED, "{stopped}");
    assert_eq!(stopped["state"], "stopping");
});

// A client typo must never weaken isolation or start an unintended sandbox.
local_test!(rest_sandbox_rejects_policy_overrides, {
    let harness = RestTestHarness::new().await;
    let request = json!({
        "request_id": Uuid::new_v4(),
        "execution_platform": "oci",
        "image": "busybox:1.37.0",
        "resources": {
            "cpu_millis": 250,
            "memory_mb": 128
        },
        "network": "allow_all"
    });

    let (status, body) = harness
        .json_request(Method::POST, "/v1/sandboxes", true, Some(request))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
});
