use crate::common;
use crate::common::convergence::wait_until;
use crate::common::testkit::vfio_gpu_worker;
use crate::harness::RestTestHarness;
use axum::http::{Method, StatusCode};
use serde_json::json;
use std::time::Duration;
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
