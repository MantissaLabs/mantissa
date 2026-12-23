use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, ensure};
use bollard::Docker;
use bollard::models::CreateImageInfo;
use bollard::query_parameters::WaitContainerOptionsBuilder;
use futures::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use uuid::Uuid;

use mantissa_sandbox_policy::MANTISSA_SANDBOX_POLICY_ENV_VAR;

use crate::runtime::types::{
    RuntimeAttachOptions, RuntimeBackend, RuntimeCreateRequest, RuntimeError, RuntimeExecOptions,
    RuntimeListScope, RuntimeLogFrame, RuntimeLogStream, RuntimeSandboxPolicy,
};
use crate::workload::model::{ExecutionPlatform, IsolationMode};

use super::DockerRuntimeBackend;
use super::conversions::classify_runtime_error;
use super::sandbox::{parse_sandboxed_container_metadata, resolve_effective_sandbox_command_parts};
use super::{
    DOCKER_NONO_PROFILE, DOCKER_SANDBOXED_PROFILE, DOCKER_STANDARD_PROFILE,
    MANTISSA_SANDBOX_ENABLED_LABEL,
};

#[test]
fn classify_runtime_error_maps_404_to_not_found() {
    let error = bollard::errors::Error::DockerResponseServerError {
        status_code: 404,
        message: "No such container".to_string(),
    };
    let mapped = classify_runtime_error("demo-container", error);
    assert!(matches!(mapped, RuntimeError::NotFound(ref id) if id == "demo-container"));
}

#[test]
fn classify_runtime_error_preserves_non_404_backend_status() {
    let error = bollard::errors::Error::DockerResponseServerError {
        status_code: 409,
        message: "Conflict".to_string(),
    };
    let mapped = classify_runtime_error("demo-container", error);
    assert!(matches!(
        mapped,
        RuntimeError::Backend {
            status_code: Some(409),
            ..
        }
    ));
}

#[test]
fn standard_backend_advertises_only_standard_oci_contracts() {
    let manager = DockerRuntimeBackend {
        docker: Docker::connect_with_http("http://127.0.0.1:1", 120, bollard::API_DEFAULT_VERSION)
            .expect("construct docker http client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };
    let support = manager.advertised_support();

    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Standard,
        None,
        &[],
    ));
    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Standard,
        Some(DOCKER_STANDARD_PROFILE),
        &[],
    ));
    assert!(!support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Sandboxed,
        None,
        &[],
    ));
}

#[test]
fn docker_backend_with_helper_advertises_both_execution_modes() {
    let manager = DockerRuntimeBackend {
        docker: Docker::connect_with_http("http://127.0.0.1:1", 120, bollard::API_DEFAULT_VERSION)
            .expect("construct docker http client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(Some(
            "/tmp/mantissa-sandbox-init".into(),
        ))),
        docker_config_path: None,
    };
    let support = manager.advertised_support();

    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Sandboxed,
        None,
        &[],
    ));
    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Sandboxed,
        Some(DOCKER_SANDBOXED_PROFILE),
        &[],
    ));
    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Sandboxed,
        Some(DOCKER_NONO_PROFILE),
        &[],
    ));
    assert!(support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Standard,
        None,
        &[],
    ));
    assert!(!support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Standard,
        Some(DOCKER_NONO_PROFILE),
        &[],
    ));
    assert!(!support.supports_requirements(
        ExecutionPlatform::Oci,
        IsolationMode::Sandboxed,
        Some(DOCKER_STANDARD_PROFILE),
        &[],
    ));
}

/// Repair needs disposable checks that workload lookup must ignore.
/// Exited containers remain available for logs without holding their GPUs.
#[tokio::test]
async fn docker_inventory_scope_preserves_full_scans_and_filters_workloads() {
    use axum::{
        Json, Router,
        extract::{Query, State},
        routing::get,
    };

    /// Capture the engine query so the test checks the actual HTTP selector.
    async fn list(
        State(tx): State<mpsc::UnboundedSender<HashMap<String, String>>>,
        Query(query): Query<HashMap<String, String>>,
    ) -> Json<Vec<serde_json::Value>> {
        let full_inventory = !query.contains_key("filters");
        tx.send(query).expect("record list query");
        let mut containers = vec![
            serde_json::json!({
                "Id": "workload",
                "State": "paused",
                "Labels": {
                    "mantissa.workload_id": "owned",
                    "mantissa.gpu_uuids": "GPU-a,GPU-b"
                }
            }),
            serde_json::json!({
                "Id": "check",
                "State": "created",
                "Labels": {
                    "mantissa.workload_id": "interrupted",
                    "mantissa.sandbox.check": "true",
                    "mantissa.gpu_uuids": "GPU-c"
                }
            }),
            serde_json::json!({
                "Id": "finished",
                "State": "exited",
                "Labels": {
                    "mantissa.workload_id": "previous",
                    "mantissa.gpu_uuids": "GPU-d"
                }
            }),
        ];
        if full_inventory {
            containers.push(serde_json::json!({"Id": "foreign"}));
        }
        Json(containers)
    }

    let (tx, mut queries) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake Docker");
    let endpoint = format!("http://{}", listener.local_addr().expect("Docker address"));
    let app = Router::new()
        .route("/containers/json", get(list))
        .with_state(tx);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve Docker");
    });
    let backend = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("Docker client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };

    let all = backend
        .list_instances(RuntimeListScope::All)
        .await
        .expect("full inventory");
    let owned = backend
        .list_instances(RuntimeListScope::Workloads)
        .await
        .expect("workload inventory");
    let repair = backend
        .list_instances(RuntimeListScope::WorkloadsAndChecks)
        .await
        .expect("repair inventory");
    let attached = backend
        .attached_gpu_uuids()
        .await
        .expect("Docker GPU inventory");

    assert_eq!(all.len(), 4);
    assert_eq!(owned.len(), 2);
    assert_eq!(owned[0].id, "workload");
    assert_eq!(owned[1].id, "finished");
    assert_eq!(repair.len(), 3);
    assert_eq!(repair[1].id, "check");
    assert_eq!(
        attached,
        ["GPU-a", "GPU-b", "GPU-c"].map(String::from).into()
    );

    let full = queries.recv().await.expect("full query");
    let workloads = queries.recv().await.expect("workload query");
    let repair = queries.recv().await.expect("repair query");
    let gpus = queries.recv().await.expect("GPU query");
    assert_eq!(full.get("all").map(String::as_str), Some("true"));
    assert!(!full.contains_key("filters"));
    assert_eq!(workloads.get("all").map(String::as_str), Some("true"));
    assert_eq!(repair, workloads);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&workloads["filters"]).expect("filter JSON"),
        serde_json::json!({"label": ["mantissa.workload_id"]})
    );
    assert_eq!(gpus["all"], "true");
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&gpus["filters"]).expect("GPU filter JSON"),
        serde_json::json!({"label": ["mantissa.gpu_assigned=true"]})
    );

    server.abort();
    let _ = server.await;
}

/// Check containers must not report completion for ownership labels inherited from their image.
#[tokio::test]
async fn sandbox_check_events_do_not_change_workload_state() {
    use axum::{Router, routing::get};

    let owner = Uuid::new_v4();
    let events = [true, false]
        .map(|check| {
            serde_json::json!({
                "Type": "container",
                "Action": "die",
                "Actor": {
                    "ID": "container",
                    "Attributes": {
                        "mantissa.workload_id": owner.to_string(),
                        "mantissa.sandbox.check": check.to_string(),
                        "exitCode": "0"
                    }
                }
            })
            .to_string()
        })
        .join("\n");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("Docker event listener");
    let endpoint = format!(
        "http://{}",
        listener.local_addr().expect("listener address")
    );
    let app = Router::new().route(
        "/events",
        get(move || {
            let events = events.clone();
            async move { events }
        }),
    );
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("Docker events");
    });
    let backend = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("Docker client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };
    let (tx, mut rx) = mpsc::channel(2);
    let events = crate::runtime::types::RuntimeEvents::new("docker".into(), tx);

    backend
        .watch_runtime_events(events)
        .await
        .expect("event stream");

    assert_eq!(
        rx.try_recv().expect("workload change"),
        crate::runtime::types::RuntimeInstanceRef::new("docker", "container")
    );
    assert!(
        rx.try_recv().is_err(),
        "checks must not emit workload events"
    );
    server.abort();
    let _ = server.await;
}

/// A shared Docker backend must wrap sandboxed exec from container metadata, not registration mode.
#[tokio::test]
async fn docker_exec_uses_each_containers_sandbox_metadata() {
    use axum::{Json, Router, extract::Path, routing::get};

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake Docker");
    let endpoint = format!("http://{}", listener.local_addr().expect("Docker address"));
    let app = Router::new().route("/containers/{name}/json", get(|Path(name): Path<String>| async move {
        let sandboxed = name == "sandboxed";
        Json(serde_json::json!({"Config": {
            "Labels": if sandboxed { serde_json::json!({"mantissa.sandbox.enabled": "true"}) } else { serde_json::json!({}) },
            "Env": if sandboxed { vec![format!("{MANTISSA_SANDBOX_POLICY_ENV_VAR}=encoded-policy")] } else { Vec::new() },
            "WorkingDir": "/workspace"
        }}))
    }));
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve Docker");
    });
    let backend = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("Docker client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };
    let command = vec!["/bin/tool".to_string()];

    let standard = backend
        .prepare_sandboxed_exec("standard", &command)
        .await
        .expect("standard exec");
    let sandboxed = backend
        .prepare_sandboxed_exec("sandboxed", &command)
        .await
        .expect("sandboxed exec");
    assert_eq!(standard.command, command);
    assert!(standard.env_vars.is_none());
    assert_eq!(
        sandboxed.command,
        vec!["/mantissa-sandbox-init", "--", "/bin/tool"]
    );
    assert_eq!(
        sandboxed.env_vars,
        Some(vec![format!(
            "{MANTISSA_SANDBOX_POLICY_ENV_VAR}=encoded-policy"
        )])
    );
    assert_eq!(sandboxed.working_dir.as_deref(), Some("/workspace"));

    server.abort();
    let _ = server.await;
}

/// One daemon must preserve both launch paths even when both receive a sandbox policy.
#[tokio::test]
async fn docker_create_selects_sandboxing_from_each_request() {
    use axum::{
        Json, Router,
        extract::State,
        routing::{get, post},
    };

    /// Retain the create body so helper injection is checked at the Docker API boundary.
    async fn create(
        State(tx): State<mpsc::UnboundedSender<serde_json::Value>>,
        Json(body): Json<serde_json::Value>,
    ) -> (axum::http::StatusCode, Json<serde_json::Value>) {
        tx.send(body).expect("record create body");
        (
            axum::http::StatusCode::CREATED,
            Json(serde_json::json!({"Id": "container", "Warnings": []})),
        )
    }

    let (tx, mut bodies) = mpsc::unbounded_channel();
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind fake Docker");
    let endpoint = format!("http://{}", listener.local_addr().expect("Docker address"));
    let app = Router::new()
        .route("/containers/create", post(create))
        .route(
            "/images/{image}/json",
            get(|| async { Json(serde_json::json!({"Config": {"WorkingDir": "/workspace"}})) }),
        )
        .route(
            "/containers/{id}/start",
            post(|| async { axum::http::StatusCode::NO_CONTENT }),
        )
        .route(
            "/containers/{id}/wait",
            post(|| async { Json(serde_json::json!({"StatusCode": 0})) }),
        )
        .route(
            "/containers/{id}",
            axum::routing::delete(|| async { axum::http::StatusCode::NO_CONTENT }),
        )
        .with_state(tx);
    let server = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve Docker");
    });
    let backend = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("Docker client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(Some(
            "/host/mantissa-sandbox-init".into(),
        ))),
        docker_config_path: None,
    };

    for isolation_mode in [IsolationMode::Standard, IsolationMode::Sandboxed] {
        backend
            .create_instance(RuntimeCreateRequest {
                name: isolation_mode.as_str().to_string(),
                image: "test-image".to_string().into(),
                isolation_mode,
                sandbox_policy: Some(RuntimeSandboxPolicy::default()),
                command: Some(vec!["/bin/tool".to_string()]),
                ..Default::default()
            })
            .await
            .expect("create instance");
    }
    let standard = bodies.recv().await.expect("standard create");
    let check = bodies.recv().await.expect("sandbox check");
    let sandboxed = bodies.recv().await.expect("sandboxed create");

    assert_eq!(check["Cmd"], serde_json::json!(["--check", "/bin/tool"]));
    assert_eq!(check["HostConfig"]["NetworkMode"], "none");
    assert_eq!(check["Labels"]["mantissa.sandbox.check"], "true");
    assert_eq!(sandboxed["Labels"]["mantissa.sandbox.check"], "false");
    assert_eq!(check["Env"], sandboxed["Env"]);

    assert_eq!(standard["HostConfig"]["RestartPolicy"]["Name"], "no");
    assert_eq!(sandboxed["HostConfig"]["RestartPolicy"]["Name"], "no");

    assert!(standard["Entrypoint"].is_null());
    assert!(standard["Labels"]["mantissa.sandbox.enabled"].is_null());
    assert_eq!(
        sandboxed["Entrypoint"],
        serde_json::json!(["/mantissa-sandbox-init"])
    );
    assert_eq!(sandboxed["Labels"]["mantissa.sandbox.enabled"], "true");
    let env = sandboxed["Env"].as_array().expect("sandbox environment");
    let encoded = env
        .iter()
        .find_map(|value| value.as_str()?.strip_prefix("MANTISSA_SANDBOX_POLICY="))
        .expect("policy environment");
    let policy = RuntimeSandboxPolicy::decode_env_value(encoded).expect("stored policy");
    assert_eq!(policy, RuntimeSandboxPolicy::default());
    assert_eq!(
        sandboxed["HostConfig"]["Binds"],
        serde_json::json!(["/host/mantissa-sandbox-init:/mantissa-sandbox-init:ro"])
    );

    server.abort();
    let _ = server.await;
}

#[test]
fn sandbox_command_resolution_uses_requested_cmd_over_image_cmd() {
    let command = resolve_effective_sandbox_command_parts(
        "ghcr.io/mantissa/demo-agent:latest",
        Some(&["/usr/bin/demo-agent".to_string()]),
        Some(&["serve".to_string()]),
        Some(&["run".to_string(), "--once".to_string()]),
    )
    .expect("requested command should resolve");

    assert_eq!(
        command,
        vec![
            "/usr/bin/demo-agent".to_string(),
            "run".to_string(),
            "--once".to_string()
        ]
    );
}

#[test]
fn sandbox_command_resolution_falls_back_to_image_defaults() {
    let command = resolve_effective_sandbox_command_parts(
        "ghcr.io/mantissa/demo-agent:latest",
        Some(&["/usr/bin/demo-agent".to_string()]),
        Some(&["serve".to_string()]),
        None,
    )
    .expect("image defaults should resolve");

    assert_eq!(
        command,
        vec!["/usr/bin/demo-agent".to_string(), "serve".to_string()]
    );
}

#[test]
fn sandbox_metadata_parser_recovers_policy_and_workdir() {
    let labels = HashMap::from([(
        MANTISSA_SANDBOX_ENABLED_LABEL.to_string(),
        "true".to_string(),
    )]);
    let env = vec![
        "PATH=/usr/bin:/bin".to_string(),
        format!("{MANTISSA_SANDBOX_POLICY_ENV_VAR}=encoded-policy"),
    ];

    let metadata =
        parse_sandboxed_container_metadata(Some(&labels), Some(&env), Some("/workspace"))
            .expect("sandbox metadata should parse")
            .expect("sandbox metadata should be present");

    assert_eq!(metadata.encoded_policy, "encoded-policy");
    assert_eq!(metadata.working_dir.as_deref(), Some("/workspace"));
}

#[tokio::test]
async fn create_instance_preserves_conflict_status_code() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp listener");
    let address = listener.local_addr().expect("listener address");
    let endpoint = format!("http://{address}");

    let server = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept create connection");
        let mut request = Vec::new();
        let mut buffer = [0u8; 2048];
        loop {
            let bytes_read = socket.read(&mut buffer).await.expect("read create request");
            assert!(bytes_read > 0, "create request should not close early");
            request.extend_from_slice(&buffer[..bytes_read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }

        let request_text = String::from_utf8_lossy(&request);
        assert!(
            request_text.contains("POST /containers/create?"),
            "unexpected request: {request_text}"
        );
        assert!(
            request_text.contains("name=mantissa-conflict"),
            "request should carry deterministic container name: {request_text}"
        );

        let body = r#"{"message":"Conflict. The container name \"/mantissa-conflict\" is already in use."}"#;
        let response = format!(
            "HTTP/1.1 409 Conflict\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        socket
            .write_all(response.as_bytes())
            .await
            .expect("write conflict response");
    });

    let manager = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("construct docker http client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };

    let result = manager
        .create_instance(RuntimeCreateRequest {
            name: "mantissa-conflict".to_string(),
            image: "busybox:1.36".to_string().into(),
            ..Default::default()
        })
        .await;

    let err = result.expect_err("create should surface conflict");
    assert!(matches!(
        err,
        RuntimeError::Backend {
            status_code: Some(409),
            ..
        }
    ));

    server.await.expect("tcp create server should finish");
}

#[test]
fn deduplicates_identical_pull_updates() {
    let mut updates = HashMap::new();
    let update = CreateImageInfo {
        id: Some("layer-a".to_string()),
        status: Some("Downloading".to_string()),
        progress_detail: Some(bollard::models::ProgressDetail {
            current: Some(1024),
            total: Some(2048),
        }),
        ..Default::default()
    };

    assert!(DockerRuntimeBackend::should_log_pull_update(
        &mut updates,
        &update
    ));
    assert!(!DockerRuntimeBackend::should_log_pull_update(
        &mut updates,
        &update
    ));
}

#[test]
fn pull_update_logs_when_progress_changes() {
    let mut updates = HashMap::new();
    let first = CreateImageInfo {
        id: Some("layer-a".to_string()),
        status: Some("Downloading".to_string()),
        progress_detail: Some(bollard::models::ProgressDetail {
            current: Some(1024),
            total: Some(2048),
        }),
        ..Default::default()
    };
    let second = CreateImageInfo {
        id: Some("layer-a".to_string()),
        status: Some("Downloading".to_string()),
        progress_detail: Some(bollard::models::ProgressDetail {
            current: Some(2048),
            total: Some(2048),
        }),
        ..Default::default()
    };

    assert!(DockerRuntimeBackend::should_log_pull_update(
        &mut updates,
        &first
    ));
    assert!(DockerRuntimeBackend::should_log_pull_update(
        &mut updates,
        &second
    ));
}

/// Builds a Docker-backed manager for integration-style tests and skips
/// cleanly when the local environment does not expose a reachable Docker
/// daemon.
async fn docker_test_manager() -> Option<Arc<DockerRuntimeBackend>> {
    match DockerRuntimeBackend::new().await {
        Ok(manager) => Some(Arc::new(manager)),
        Err(err) => {
            eprintln!("skipping Docker-backed runtime test: {err}");
            None
        }
    }
}

#[tokio::test]
/// Validates Docker stats expose cumulative CPU and current memory usage.
async fn usage_sample_real_docker_reports_cpu_delta_and_memory() {
    let Some(manager) = docker_test_manager().await else {
        return;
    };
    manager
        .pull_image("busybox:1.36", None)
        .await
        .expect("pull busybox image");

    let container_name = format!("mantissa-usage-sample-test-{}", Uuid::new_v4());
    let container_id = manager
        .create_instance(RuntimeCreateRequest {
            name: container_name,
            image: "busybox:1.36".to_string().into(),
            command: Some(vec![
                "sh".to_string(),
                "-c".to_string(),
                "while true; do :; done".to_string(),
            ]),
            ..Default::default()
        })
        .await
        .expect("create usage sample test container");

    let result: Result<(), String> = async {
        manager
            .prepare_instance(&container_id)
            .await
            .map_err(|err| format!("start usage sample test container failed: {err}"))?;

        let first = tokio::time::timeout(
            Duration::from_secs(5),
            manager.sample_instance_usage(&container_id),
        )
        .await
        .map_err(|_| "first usage sample timed out".to_string())?
        .map_err(|err| format!("first usage sample failed: {err}"))?;

        let mut second = None;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(250)).await;
            let sample = tokio::time::timeout(
                Duration::from_secs(5),
                manager.sample_instance_usage(&container_id),
            )
            .await
            .map_err(|_| "second usage sample timed out".to_string())?
            .map_err(|err| format!("second usage sample failed: {err}"))?;
            let cpu_advanced = sample.cpu_usage_nanos > first.cpu_usage_nanos;
            second = Some(sample);
            if cpu_advanced {
                break;
            }
        }
        let second = second.expect("sample loop always records one usage sample");

        if second.sampled_at_unix_ms < first.sampled_at_unix_ms {
            return Err(format!(
                "usage sample timestamps regressed: first={} second={}",
                first.sampled_at_unix_ms, second.sampled_at_unix_ms
            ));
        }
        if second.cpu_usage_nanos <= first.cpu_usage_nanos {
            return Err(format!(
                "expected busy container CPU to increase: first={} second={}",
                first.cpu_usage_nanos, second.cpu_usage_nanos
            ));
        }
        if second.memory_current_bytes == 0 {
            return Err("expected Docker memory sample to report non-zero bytes".to_string());
        }
        Ok(())
    }
    .await;

    if let Err(err) = manager.remove_instance(&container_id, true, true).await {
        panic!("cleanup usage sample test container failed: {err}");
    }
    if let Err(err) = result {
        panic!("{err}");
    }
}

#[tokio::test]
async fn tty_attach_forwards_initial_prompt_without_waiting_for_newline() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tcp listener");
    let address = listener.local_addr().expect("listener address");
    let endpoint = format!("http://{address}");

    let server = tokio::spawn(async move {
        let (mut inspect_socket, _) = listener.accept().await.expect("accept inspect connection");
        let mut request = Vec::new();
        let mut buffer = [0u8; 1024];
        loop {
            let bytes_read = inspect_socket
                .read(&mut buffer)
                .await
                .expect("read inspect request");
            assert!(bytes_read > 0, "inspect request should not close early");
            request.extend_from_slice(&buffer[..bytes_read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }

        let request_text = String::from_utf8_lossy(&request);
        assert!(
            request_text.contains("GET /containers/demo-container/json"),
            "unexpected request: {request_text}"
        );

        inspect_socket
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 26\r\nConnection: close\r\n\r\n{\"State\":{\"Running\":true}}",
            )
            .await
            .expect("write inspect response");

        let (mut attach_socket, _) = listener.accept().await.expect("accept attach connection");
        request.clear();
        loop {
            let bytes_read = attach_socket
                .read(&mut buffer)
                .await
                .expect("read attach request");
            assert!(bytes_read > 0, "attach request should not close early");
            request.extend_from_slice(&buffer[..bytes_read]);
            if request.windows(4).any(|window| window == b"\r\n\r\n") {
                break;
            }
        }

        let request_text = String::from_utf8_lossy(&request);
        assert!(
            request_text.contains("POST /containers/demo-container/attach?"),
            "unexpected request: {request_text}"
        );

        attach_socket
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tcp\r\n\r\n/ # ",
            )
            .await
            .expect("write attach upgrade response");

        let bytes_read = attach_socket
            .read(&mut buffer)
            .await
            .expect("read forwarded attach stdin");
        assert_eq!(&buffer[..bytes_read], b"exit\n");
    });

    let manager = DockerRuntimeBackend {
        docker: Docker::connect_with_http(&endpoint, 120, bollard::API_DEFAULT_VERSION)
            .expect("construct docker http client"),
        nono_helper_host_path: std::sync::Arc::new(parking_lot::RwLock::new(None)),
        docker_config_path: None,
    };
    let options = RuntimeAttachOptions {
        tty: true,
        ..Default::default()
    };
    let (output_tx, mut output_rx) = mpsc::channel(8);
    let (input_tx, input_rx) = mpsc::channel(8);

    let attach = tokio::spawn(async move {
        manager
            .attach_tty_container_raw("demo-container", &options, output_tx, input_rx)
            .await
            .expect("attach tty container")
    });

    let frame = tokio::time::timeout(Duration::from_secs(1), output_rx.recv())
        .await
        .expect("initial prompt should arrive promptly")
        .expect("initial prompt frame");
    assert_eq!(frame.stream, RuntimeLogStream::Console);
    assert_eq!(frame.message, b"/ # ");

    input_tx
        .send(b"exit\n".to_vec())
        .await
        .expect("forward stdin to tty attach");
    drop(input_tx);

    attach.await.expect("attach task should finish");
    server.await.expect("tcp attach server should finish");
}

const SHELL_PROMPT: &str = "mantissa> ";

/// Exercise the real Docker stream and remove the shell even when a prompt never arrives.
async fn with_docker_shell(
    check: impl AsyncFnOnce(&DockerRuntimeBackend, &str) -> anyhow::Result<()>,
) {
    let Some(manager) = docker_test_manager().await else {
        return;
    };
    manager
        .pull_image("busybox:1.36", None)
        .await
        .expect("pull busybox image");

    let id = manager
        .create_instance(RuntimeCreateRequest {
            name: format!("mantissa-tty-{}", Uuid::new_v4()),
            image: "busybox:1.36".to_owned().into(),
            command: Some(vec!["sh".into(), "-i".into()]),
            env_vars: Some(vec![format!("PS1={SHELL_PROMPT}")].into()),
            tty: true,
            open_stdin: true,
            ..Default::default()
        })
        .await
        .expect("create shell container");

    let result = tokio::time::timeout(Duration::from_secs(10), async {
        manager.prepare_instance(&id).await?;
        check(&manager, &id).await
    })
    .await;

    manager
        .remove_instance(&id, true, true)
        .await
        .expect("remove shell container");
    result
        .expect("Docker terminal stalled")
        .expect("exercise Docker terminal");
}

/// Wait for the full shell prompt even when Docker splits it across frames.
async fn read_prompt(frames: &mut mpsc::Receiver<RuntimeLogFrame>) -> anyhow::Result<String> {
    let mut output = Vec::new();
    while !output.ends_with(SHELL_PROMPT.as_bytes()) {
        let frame = frames
            .recv()
            .await
            .context("shell exited before its prompt")?;
        ensure!(
            frame.stream == RuntimeLogStream::Console,
            "unexpected stream: {frame:?}"
        );
        output.extend(frame.message);
    }

    Ok(String::from_utf8(output)?)
}

/// Distinguish the terminal's echo from command output and catch repeated submissions.
async fn run_shell_commands<T: From<Vec<u8>>>(
    input: mpsc::Sender<T>,
    mut frames: mpsc::Receiver<RuntimeLogFrame>,
) -> anyhow::Result<String> {
    let mut console = read_prompt(&mut frames).await?;

    for command in ["echo first\r", "echo second\r", "exit\r"] {
        let sent = input.send(command.as_bytes().to_vec().into()).await;
        ensure!(sent.is_ok(), "shell closed before receiving {command:?}");
    }

    while let Some(frame) = frames.recv().await {
        ensure!(
            frame.stream == RuntimeLogStream::Console,
            "unexpected stream: {frame:?}"
        );
        console.push_str(std::str::from_utf8(&frame.message)?);
    }

    let replies: Vec<_> = console
        .lines()
        .filter(|line| matches!(*line, "first" | "second"))
        .collect();
    ensure!(
        replies == ["first", "second"],
        "unexpected shell replies: {console:?}"
    );

    Ok(console)
}

/// Attach with a known window size so an idle shell can redraw its prompt.
fn shell_attach_options() -> RuntimeAttachOptions {
    RuntimeAttachOptions {
        tty: true,
        tty_width: Some(80),
        tty_height: Some(24),
        ..Default::default()
    }
}

/// Drive the same shell interaction on the first attachment and after reconnecting.
async fn attach_shell(manager: &DockerRuntimeBackend, id: &str) -> anyhow::Result<()> {
    let (output, frames) = mpsc::channel(8);
    let (input, events) = mpsc::channel(1);
    let options = shell_attach_options();

    let attach = manager.attach_tty_container_raw(id, &options, output, events);
    let (attached, commands) = tokio::join!(attach, run_shell_commands(input, frames));
    commands?;
    attached?;

    Ok(())
}

/// A shell should prompt before input and execute each attached command once.
#[tokio::test]
async fn tty_attach_real_docker_emits_prompt_before_input() {
    with_docker_shell(attach_shell).await;
}

/// A new exec shell should prompt without a forced resize and report the command status.
#[tokio::test]
async fn tty_exec_real_docker_prompts_and_accepts_repeated_input() {
    with_docker_shell(async |manager, id| {
        let (output, frames) = mpsc::channel(8);
        let (input, events) = mpsc::channel(1);
        let options = RuntimeExecOptions {
            command: vec!["sh".into(), "-i".into()],
            tty: true,
            tty_width: Some(80),
            tty_height: Some(24),
            ..Default::default()
        };

        let exec = manager.exec_instance_stream(id, &options, output, events);
        let (result, commands) = tokio::join!(exec, run_shell_commands(input, frames));
        let console = commands?;

        ensure!(
            console.matches(SHELL_PROMPT).count() == 3,
            "expected one prompt per command: {console:?}"
        );
        ensure!(
            result?.exit_code == Some(0),
            "shell did not exit successfully"
        );

        Ok(())
    })
    .await;
}

/// Losing the output reader must still send Ctrl-C before Ctrl-D so an
/// abandoned sandbox terminal can discard a partially typed command.
#[tokio::test]
async fn tty_exec_real_docker_interrupts_sandbox_when_output_closes() {
    with_docker_shell(async |manager, id| {
        // Raw mode lets the test read both keys before the terminal handles them.
        // The pipe lets a second exec read them after the first stream closes.
        let script = r#"
            stty raw -echo
            mkfifo /tmp/keys
            echo ready
            dd bs=1 count=2 > /tmp/keys
        "#;
        let options = RuntimeExecOptions {
            command: vec!["sh".into(), "-c".into(), script.into()],
            tty: true,
            interrupt_on_disconnect: true,
            ..Default::default()
        };
        let (output, frames) = mpsc::channel(1);
        let (_input, events) = mpsc::channel(1);
        drop(frames);

        let result = manager
            .exec_instance_stream(id, &options, output, events)
            .await?;
        ensure!(result.exit_code.is_none(), "shell exited before disconnect");

        let check = r#"test "$(cat /tmp/keys)" = "$(printf '\003\004')""#;
        let command = ["sh".into(), "-c".into(), check.into()];
        let result = manager.exec_instance(id, &command, None).await?;
        ensure!(
            result.exit_code == Some(0),
            "expected Ctrl-C followed by Ctrl-D"
        );

        Ok(())
    })
    .await;
}

/// A command without a terminal must still receive pipe EOF, keep stderr
/// separate from stdout and return its exit status after the last output.
#[tokio::test]
async fn exec_real_docker_preserves_pipes_and_exit_status() {
    with_docker_shell(async |manager, id| {
        let options = RuntimeExecOptions {
            command: vec![
                "sh".into(),
                "-c".into(),
                "cat\necho error >&2\nexit 7".into(),
            ],
            ..Default::default()
        };
        let (output, mut frames) = mpsc::channel(1);
        let (input, events) = mpsc::channel(1);
        input.send(b"partial".to_vec().into()).await?;
        drop(input);

        let exec = manager.exec_instance_stream(id, &options, output, events);
        let collect = async move {
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();

            while let Some(frame) = frames.recv().await {
                match frame.stream {
                    RuntimeLogStream::StdOut => stdout.extend(frame.message),
                    RuntimeLogStream::StdErr => stderr.extend(frame.message),
                    RuntimeLogStream::Console => anyhow::bail!("unexpected terminal output"),
                }
            }

            Ok::<_, anyhow::Error>((stdout, stderr))
        };
        let (result, streams) = tokio::join!(exec, collect);
        let (stdout, stderr) = streams?;

        ensure!(stdout == b"partial", "unexpected stdout: {stdout:?}");
        ensure!(stderr == b"error\n", "unexpected stderr: {stderr:?}");
        ensure!(result?.exit_code == Some(7), "lost command exit status");

        Ok(())
    })
    .await;
}

/// Disconnecting without EOF leaves the original shell available for reattachment.
#[tokio::test]
async fn tty_attach_real_docker_reattach_redraws_prompt_after_disconnect() {
    with_docker_shell(async |manager, id| {
        let options = shell_attach_options();
        {
            let (output, mut frames) = mpsc::channel(8);
            let (_input, events) = mpsc::channel(1);
            let attach = manager.attach_tty_container_raw(id, &options, output, events);

            tokio::select! {
                result = attach => anyhow::bail!("attachment ended before the prompt: {result:?}"),
                prompt = read_prompt(&mut frames) => prompt?,
            };
        }

        attach_shell(manager, id).await
    })
    .await;
}

#[tokio::test]
async fn tty_attach_rejects_exited_container() {
    let Some(manager) = docker_test_manager().await else {
        return;
    };
    manager
        .pull_image("busybox:1.36", None)
        .await
        .expect("pull busybox image");

    let container_name = format!("mantissa-tty-attach-stopped-{}", Uuid::new_v4());
    let container_id = manager
        .create_instance(RuntimeCreateRequest {
            name: container_name,
            image: "busybox:1.36".to_string().into(),
            command: Some(vec!["/bin/true".to_string()]),
            tty: true,
            open_stdin: true,
            ..Default::default()
        })
        .await
        .expect("create stopped tty attach test container");
    manager
        .prepare_instance(&container_id)
        .await
        .expect("start stopped tty attach test container");

    let mut wait = manager.docker.wait_container(
        &container_id,
        Some(
            WaitContainerOptionsBuilder::new()
                .condition("not-running")
                .build(),
        ),
    );
    wait.next()
        .await
        .expect("wait item")
        .expect("container should stop cleanly");

    let (output_tx, _output_rx) = mpsc::channel(1);
    let (_input_tx, input_rx) = mpsc::channel(1);
    let result = manager
        .attach_tty_container_raw(
            &container_id,
            &RuntimeAttachOptions {
                tty: true,
                tty_width: Some(80),
                tty_height: Some(24),
                ..Default::default()
            },
            output_tx,
            input_rx,
        )
        .await;

    if let Err(err) = manager.remove_instance(&container_id, true, true).await {
        panic!("cleanup stopped attach test container failed: {err}");
    }
    let message = result.expect_err("attach should reject exited container");
    assert!(
        message.to_string().contains("not running"),
        "unexpected attach error: {message}"
    );
}
