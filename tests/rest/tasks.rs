use async_trait::async_trait;
use axum::http::{Method, Response, StatusCode, header::CONTENT_TYPE};
use base64::{Engine, engine::general_purpose::STANDARD};
use chrono::Utc;
use futures::{SinkExt, StreamExt};
use mantissa::runtime::testing::new_in_memory_runtime_backend;
use mantissa::runtime::types::{
    RuntimeAttachOptions, RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities,
    RuntimeCreateRequest, RuntimeError, RuntimeExecInput, RuntimeExecOptions, RuntimeExecResult,
    RuntimeInfo, RuntimeListScope, RuntimeLogFrame, RuntimeLogStream, RuntimeLogsOptions,
    RuntimeNetworkConfig, RuntimeResult, RuntimeStateInfo, RuntimeSupportContract,
    RuntimeSupportProfile,
};
use mantissa::task::types::{TaskValue, TaskValueDraft};
use mantissa::workload::model::{ExecutionPlatform, IsolationMode, WorkloadPhase};
use mantissa_store::uuid_key::UuidKey;
use serde_json::{Value, json};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::net::TcpStream;
use tokio::sync::Mutex as AsyncMutex;
use tokio_tungstenite::{
    MaybeTlsStream, WebSocketStream, connect_async,
    tungstenite::{Message, client::IntoClientRequest},
};
use uuid::Uuid;

use crate::common;
use crate::harness::{RestTestHarness, RestTestListener};

type LogCall = (String, RuntimeLogsOptions);
type AttachCall = (String, RuntimeAttachOptions);
type ExecCall = (String, RuntimeExecOptions);
pub(super) type RestWebSocket = WebSocketStream<MaybeTlsStream<TcpStream>>;

#[derive(Default)]
pub(super) struct StaticTaskStreamsRuntimeBackend {
    frames: AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>,
    pub(super) labels: AsyncMutex<HashMap<String, HashMap<String, String>>>,
    log_calls: AsyncMutex<Vec<LogCall>>,
    attach_calls: AsyncMutex<Vec<AttachCall>>,
    stream_finished: tokio_util::sync::CancellationToken,
    pause_input: Option<tokio::sync::Notify>,
    pub(super) exec_calls: AsyncMutex<Vec<ExecCall>>,
    pub(super) inputs: AsyncMutex<HashMap<String, Vec<RuntimeExecInput>>>,
}

#[async_trait]
impl RuntimeBackend for StaticTaskStreamsRuntimeBackend {
    /// Advertises the stream capabilities exercised by the REST task routes.
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            logs: true,
            attach: true,
            interactive_exec: true,
            ..RuntimeCapabilities::default()
        }
    }

    /// Allow both task and sandbox fixtures to open streams with their own isolation mode.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        RuntimeSupportProfile::from_exact_contracts(
            [IsolationMode::Standard, IsolationMode::Sandboxed]
                .map(|mode| RuntimeSupportContract::new(ExecutionPlatform::Oci, mode, None)),
            self.capabilities().feature_flags(),
        )
    }

    /// Creates one synthetic runtime handle for task startup paths not used by these tests.
    async fn create_instance(
        &self,
        _request: RuntimeCreateRequest,
    ) -> Result<String, RuntimeError> {
        Ok(Uuid::new_v4().to_string())
    }

    /// Prepares this test runtime before the manager provisions workload attachments.
    async fn prepare_instance(&self, _container_id: &str) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Completes synthetic startup after the manager configures the workload networks.
    async fn start_instance(&self, _runtime_id: &str) -> RuntimeResult<()> {
        Ok(())
    }

    /// Supplies the synthetic namespace used by the attachment provisioner in these tests.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        _network_id: uuid::Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        let info = self.inspect_instance(runtime_id).await?;
        Ok(info
            .state
            .pid
            .filter(|pid| *pid > 0)
            .and_then(|pid| i32::try_from(pid).ok())
            .map(RuntimeAttachmentTarget::NetworkNamespacePid))
    }

    /// Accepts network configuration without changing host devices in this test backend.
    async fn configure_instance_networks(
        &self,
        _runtime_id: &str,
        _networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        Ok(())
    }

    /// Stops one synthetic runtime instance.
    async fn stop_instance(
        &self,
        _container_id: &str,
        _timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Restarts one synthetic runtime instance.
    async fn restart_instance(
        &self,
        _container_id: &str,
        _timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Removes one synthetic runtime instance.
    async fn remove_instance(
        &self,
        _container_id: &str,
        _force: bool,
        _remove_volumes: bool,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Lists no runtime instances because tests seed the replicated task store directly.
    async fn list_instances(
        &self,
        _scope: RuntimeListScope,
    ) -> Result<Vec<RuntimeInfo>, RuntimeError> {
        Ok(Vec::new())
    }

    /// Reports seeded runtime handles as running.
    async fn inspect_instance(&self, container_id: &str) -> Result<RuntimeInfo, RuntimeError> {
        let exists = self.frames.lock().await.contains_key(container_id);
        if !exists {
            return Err(RuntimeError::NotFound(container_id.to_string()));
        }

        Ok(RuntimeInfo {
            id: container_id.to_string(),
            name: container_id.to_string(),
            labels: self
                .labels
                .lock()
                .await
                .get(container_id)
                .cloned()
                .unwrap_or_default(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    /// Treats all images as pullable in the synthetic backend.
    async fn pull_image(
        &self,
        _image: &str,
        _registry_auth: Option<&mantissa::runtime::registry_auth::RegistryAuth>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Streams pre-seeded log frames while recording the options REST produced.
    async fn stream_instance_logs(
        &self,
        container_id: &str,
        options: &RuntimeLogsOptions,
        logs_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
    ) -> Result<(), RuntimeError> {
        self.log_calls
            .lock()
            .await
            .push((container_id.to_string(), options.clone()));
        self.send_seeded_frames(container_id, logs_tx).await
    }

    /// Streams pre-seeded attach frames and captures forwarded stdin chunks.
    async fn attach_instance(
        &self,
        container_id: &str,
        options: &RuntimeAttachOptions,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        input_rx: tokio::sync::mpsc::Receiver<Vec<u8>>,
    ) -> Result<(), RuntimeError> {
        let _finished = self.stream_finished.clone().drop_guard();

        self.attach_calls
            .lock()
            .await
            .push((container_id.to_string(), options.clone()));
        self.send_seeded_frames(container_id, output_tx).await?;
        self.collect_input(container_id, input_rx).await;
        Ok(())
    }

    /// Streams pre-seeded exec frames, captures stdin, and returns a zero exit code.
    async fn exec_instance_stream(
        &self,
        container_id: &str,
        options: &RuntimeExecOptions,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        input_rx: tokio::sync::mpsc::Receiver<RuntimeExecInput>,
    ) -> Result<RuntimeExecResult, RuntimeError> {
        let _finished = self.stream_finished.clone().drop_guard();

        self.exec_calls
            .lock()
            .await
            .push((container_id.to_string(), options.clone()));
        self.send_seeded_frames(container_id, output_tx).await?;
        self.collect_input(container_id, input_rx).await;
        Ok(RuntimeExecResult { exit_code: Some(0) })
    }
}

impl StaticTaskStreamsRuntimeBackend {
    /// Hold stdin open without reading so writes can fill the worker queue.
    pub(super) fn with_paused_input() -> Self {
        Self {
            pause_input: Some(Default::default()),
            ..Default::default()
        }
    }

    /// Adds ordered runtime frames for one seeded task id.
    pub(super) async fn seed_frames(&self, task_id: Uuid, frames: Vec<RuntimeLogFrame>) {
        self.frames
            .lock()
            .await
            .insert(runtime_handle(task_id), frames);
    }

    /// Sends all frames known for one runtime handle.
    async fn send_seeded_frames(
        &self,
        container_id: &str,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
    ) -> Result<(), RuntimeError> {
        let frames = self
            .frames
            .lock()
            .await
            .get(container_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if output_tx.send(frame).await.is_err() {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Record input and resizes so tests can check the order seen by the runtime.
    async fn collect_input(
        &self,
        container_id: &str,
        mut input_rx: tokio::sync::mpsc::Receiver<impl Into<RuntimeExecInput>>,
    ) {
        if let Some(resume) = &self.pause_input {
            resume.notified().await;
        }

        let mut chunks = Vec::new();
        while let Some(chunk) = input_rx.recv().await {
            chunks.push(chunk.into());
        }

        self.inputs
            .lock()
            .await
            .insert(container_id.to_string(), chunks);
    }

    /// Require cancellation to release the runtime without turning a disconnect into EOF.
    pub(super) async fn expect_disconnect(&self, id: Uuid) {
        tokio::time::timeout(Duration::from_secs(10), self.stream_finished.cancelled())
            .await
            .expect("disconnected WebSocket retained the runtime stream");

        // The runtime records an input stream only when it receives EOF.
        let inputs = self.inputs.lock().await;
        assert!(
            !inputs.contains_key(&runtime_handle(id)),
            "disconnecting closed stdin before cancellation"
        );
    }
}

/// Returns a minimal standalone task start body for the REST facade.
fn task_start(name: &str) -> Value {
    json!({
        "name": name,
        "image": "alpine:3.20",
        "command": ["sh", "-lc", "sleep 60"],
        "cpu_millis": 250,
        "memory_bytes": 134217728
    })
}

/// Starts one standalone task and returns the response id plus decoded body.
async fn start_task(harness: &RestTestHarness, name: &str) -> (String, Value) {
    let (status, value) = harness
        .json_request(Method::POST, "/v1/tasks", true, Some(task_start(name)))
        .await;
    if status != StatusCode::OK {
        panic!("task start failed with status={status}; body={value}");
    }
    let task_id = value["id"].as_str().expect("task id").to_string();
    (task_id, value)
}

/// Returns the runtime handle Mantissa derives for a standalone task.
pub(super) fn runtime_handle(task_id: Uuid) -> String {
    format!("mantissa-{task_id}")
}

/// Builds a replicated task value for REST tests without starting a runtime instance.
pub(super) fn seeded_task_value(
    task_id: Uuid,
    node_id: Uuid,
    name: &str,
    phase: WorkloadPhase,
) -> TaskValue {
    TaskValue::new(TaskValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: name.to_string(),
        image: "alpine:3.20".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: IsolationMode::Standard,
        isolation_profile: None,
        state: phase,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["sh".to_string(), "-lc".to_string(), "sleep 60".to_string()],
        tty: false,
        node_id,
        node_name: "rest-node".to_string(),
        slot_ids: Vec::new(),
        networks: Vec::new(),
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        ports: Vec::new(),
        owner: None,
        lease_id: None,
        lease_coordinator_node_id: None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 1,
        last_terminal_observed_launch: None,
    })
}

/// Inserts one task row directly so stream tests can target a deterministic runtime handle.
async fn seed_stream_task(
    harness: &RestTestHarness,
    task_id: Uuid,
    name: &str,
    phase: WorkloadPhase,
) {
    let value = seeded_task_value(task_id, harness.node_id, name, phase);
    harness
        .node()
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), value.into())
        .await
        .expect("seed REST stream task");
}

/// Opens one authenticated REST WebSocket connection.
pub(super) async fn connect_websocket(
    url: String,
    token: &str,
) -> (RestWebSocket, Response<Option<Vec<u8>>>) {
    let mut request = url.into_client_request().expect("build WebSocket request");
    request.headers_mut().insert(
        "authorization",
        format!("Bearer {token}")
            .parse()
            .expect("authorization header"),
    );
    connect_async(request)
        .await
        .expect("connect REST WebSocket")
}

/// Reads the next text WebSocket message as JSON.
pub(super) async fn next_websocket_json(socket: &mut RestWebSocket) -> Value {
    match socket.next().await.expect("WebSocket message") {
        Ok(Message::Text(text)) => serde_json::from_str(text.as_ref()).expect("JSON event"),
        Ok(Message::Close(frame)) => panic!("WebSocket closed before JSON event: {frame:?}"),
        Ok(other) => panic!("unexpected WebSocket message: {other:?}"),
        Err(error) => panic!("WebSocket read failed: {error}"),
    }
}

const STDIN_CHUNK_SIZE: usize = 8 * 1024;
const STDIN_CHUNKS: usize = 2 * mantissa_rest::stream::task_exec::TASK_INTERACTIVE_EVENT_BUFFER;

/// Send more chunks than the worker can queue, each with a distinct byte
/// so the runtime can verify the order after it resumes reading.
pub(super) async fn fill_stdin(socket: &mut RestWebSocket) {
    for index in 0..STDIN_CHUNKS {
        let data = Message::binary(vec![index as u8; STDIN_CHUNK_SIZE]);
        socket.send(data).await.expect("send stdin");
    }
}

/// Builds one REST WebSocket input event from raw bytes.
pub(super) fn input_message(bytes: &[u8]) -> Message {
    Message::Text(
        json!({
            "type": "input",
            "data_base64": STANDARD.encode(bytes)
        })
        .to_string()
        .into(),
    )
}

/// Builds the REST WebSocket close-input control event.
pub(super) fn close_input_message() -> Message {
    Message::Text(json!({"type": "close_input"}).to_string().into())
}

/// Decodes one REST stream frame data field.
pub(super) fn event_data(value: &Value) -> Vec<u8> {
    STANDARD
        .decode(value["data_base64"].as_str().expect("event data"))
        .expect("decode event data")
}

local_test!(rest_tasks_start_returns_requested_resources, {
    let harness = RestTestHarness::new().await;

    let (_task_id, value) = start_task(&harness, "rest-task-start").await;
    assert_eq!(value["name"], "rest-task-start");
    assert_eq!(value["cpu_millis"], 250);
    assert_eq!(value["memory_mib"], 128);
});

local_test!(rest_tasks_start_and_inspect_sandboxed_task, {
    let harness = RestTestHarness::new_with_runtime_backend(new_in_memory_runtime_backend()).await;
    let mut body = task_start("sandboxed-task");
    let policy = json!({
        "working_directory": "/workspace",
        "filesystem": [
            {
                "path": "/workspace",
                "kind": "directory",
                "access": "read_write",
                "optional": false
            },
            {
                "path": "/tmp",
                "kind": "directory",
                "access": "read_write",
                "optional": true
            }
        ],
        "network": "blocked"
    });
    body["execution_platform"] = json!("oci");
    body["isolation_mode"] = json!("sandboxed");
    body["isolation_profile"] = json!("oci-default");
    body["sandbox_policy"] = policy.clone();

    let (status, started) = harness
        .json_request(Method::POST, "/v1/tasks", true, Some(body))
        .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let id = started["id"].as_str().expect("sandboxed task ID");
    let (status, task) = harness
        .json_request(Method::GET, &format!("/v1/tasks/{id}"), true, None)
        .await;

    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["execution_platform"], "oci");
    assert_eq!(task["isolation_mode"], "sandboxed");
    assert_eq!(task["isolation_profile"], "oci-default");
    assert_eq!(task["execution_metadata"]["sandbox_policy"], policy);
});

local_test!(rest_tasks_list_and_get_started_task, {
    let harness = RestTestHarness::new().await;
    let (task_id, _value) = start_task(&harness, "rest-task-read").await;

    let (status, value) = harness
        .json_request(Method::GET, "/v1/tasks", true, None)
        .await;
    assert_eq!(status, StatusCode::OK, "list response body={value}");
    assert!(
        value
            .as_array()
            .expect("tasks response is array")
            .iter()
            .any(|task| task["id"] == task_id && task["name"] == "rest-task-read")
    );

    let (status, value) = harness
        .json_request(Method::GET, "/v1/tasks/rest-task-read", true, None)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["id"], task_id);
});

local_test!(rest_tasks_inspect_retained_task_by_id_name_and_prefix, {
    let harness = RestTestHarness::new().await;
    let task_id = Uuid::parse_str("12345678-1234-4321-8765-000000000001").unwrap();
    let mut task = seeded_task_value(
        task_id,
        harness.node_id,
        "finished-task",
        WorkloadPhase::Exited(17),
    );
    task.phase_reason = Some("process exited with code 17".into());
    task.phase_progress = Some("cleanup complete".into());
    task.memory_bytes = 67_108_895;
    task.slot_ids = vec![4, 9];
    task.command = vec!["sh".into(), "-c".into(), "exit 17".into(), "".into()];
    task.task_epoch = 2;
    task.phase_version = 5;
    task.launch_attempt = 3;
    task.last_terminal_observed_launch = Some(3);
    let created_at = task.created_at.clone();

    harness
        .node()
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), task.into())
        .await
        .expect("seed retained task");

    for selector in [
        task_id.to_string(),
        "finished-task".into(),
        "12345678".into(),
        "123456781234".into(),
    ] {
        let (status, value) = harness
            .json_request(Method::GET, &format!("/v1/tasks/{selector}"), true, None)
            .await;

        assert_eq!(status, StatusCode::OK, "{selector}: {value}");
        assert_eq!(value["id"], task_id.to_string());
        assert_eq!(value["state"], "exited");
        assert_eq!(value["exit_code"], 17);
        assert_eq!(value["phase_reason"], "process exited with code 17");
        assert_eq!(value["phase_progress"], "cleanup complete");
        assert_eq!(value["created_at"], created_at);
        assert_eq!(value["launch_attempt"], 3);
        assert_eq!(value["last_terminal_observed_launch"], 3);
        assert_eq!(value["task_epoch"], 2);
        assert_eq!(value["phase_version"], 5);

        assert_eq!(value["node_id"], harness.node_id.to_string());
        assert_eq!(value["slot_ids"], json!([4, 9]));
        assert_eq!(value["memory_bytes"], 67_108_895_u64);
        assert_eq!(value["command"], json!(["sh", "-c", "exit 17", ""]));
        assert_eq!(value["networks"], json!([]));
        assert_eq!(value["volumes"], json!([]));
        assert_eq!(value["env"], json!([]));
        assert_eq!(value["secret_files"], json!([]));
        assert_eq!(value["restart_policy"], Value::Null);
        assert_eq!(value["liveness"], Value::Null);
        assert_eq!(value["lease_id"], Value::Null);
    }
});

local_test!(rest_tasks_inspect_rejects_ambiguous_and_empty_selectors, {
    // Keep stopped task records present while checking name and UUID prefix selection.
    let harness =
        RestTestHarness::new_without_background_tasks(new_in_memory_runtime_backend()).await;
    let first = Uuid::parse_str("abcdef12-0000-4000-8000-000000000001").unwrap();
    let second = Uuid::parse_str("abcdef12-0000-4000-8000-000000000002").unwrap();
    seed_stream_task(&harness, first, "duplicate", WorkloadPhase::Stopped).await;
    seed_stream_task(&harness, second, "duplicate", WorkloadPhase::Stopped).await;

    for selector in ["duplicate", "abcdef12"] {
        let (status, value) = harness
            .json_request(Method::GET, &format!("/v1/tasks/{selector}"), true, None)
            .await;

        assert_eq!(status, StatusCode::CONFLICT, "{selector}: {value}");
        assert_eq!(value["code"], "conflict");
    }

    for selector in [
        "%20",
        "missing",
        "Duplicate",
        "dupl",
        "00000000-0000-0000-0000-000000000099",
    ] {
        let (status, value) = harness
            .json_request(Method::GET, &format!("/v1/tasks/{selector}"), true, None)
            .await;
        let expected = if selector == "%20" {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::NOT_FOUND
        };

        assert_eq!(status, expected, "{selector}: {value}");
    }

    let (status, value) = harness
        .json_request(Method::GET, &format!("/v1/tasks/{first}"), true, None)
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["id"], first.to_string());

    let named = Uuid::from_u128(99);
    seed_stream_task(&harness, named, "abcdef12", WorkloadPhase::Stopped).await;
    let (status, value) = harness
        .json_request(Method::GET, "/v1/tasks/abcdef12", true, None)
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        value["id"],
        named.to_string(),
        "exact names take precedence over UUID prefixes"
    );
});

local_test!(rest_tasks_inspect_preserves_runtime_configuration, {
    use mantissa::runtime::resources::RuntimeOverhead;
    use mantissa::runtime::types::{RuntimeSandboxNetworkMode, RuntimeSandboxPolicy};
    use mantissa::volumes::types::FilesystemOwnership;
    use mantissa::workload::execution::{
        ExecutionAssignment, ImagePlatformManifest, ResolvedExecution, SelectedExecutionPlatform,
    };
    use mantissa::workload::model::{
        WorkloadEnvironmentVariable, WorkloadSecretFile, WorkloadSecretReference,
        WorkloadVolumeMount,
    };
    use mantissa::workload::types::{
        WorkloadLivenessProbe, WorkloadLivenessProbeKind, WorkloadPortBinding,
        WorkloadPortProtocol, WorkloadRestartPolicy, WorkloadRestartPolicyKind,
    };

    // Prevent cleanup from removing this stopped task before its configuration is read.
    let harness =
        RestTestHarness::new_without_background_tasks(new_in_memory_runtime_backend()).await;
    let task_id = Uuid::new_v4();
    let network_id = Uuid::new_v4();
    let volume_id = Uuid::new_v4();
    let version_id = Uuid::new_v4();
    let mut task = seeded_task_value(
        task_id,
        harness.node_id,
        "configured-task",
        WorkloadPhase::Stopped,
    );
    task.tty = true;
    task.execution_platform = ExecutionPlatform::MicroVm;
    task.isolation_mode = IsolationMode::Sandboxed;
    task.isolation_profile = Some("sandbox".into());
    let architecture = "aarch64";
    let image_digest = format!("sha256:{}", "a".repeat(64));
    let image_manifest = format!("sha256:{}", "b".repeat(64));
    let boot_bundle = format!("registry.example/boot@sha256:{}", "c".repeat(64));
    let boot_manifest = format!("sha256:{}", "d".repeat(64));
    let mut contract = RuntimeSupportContract::new(
        task.execution_platform,
        task.isolation_mode,
        task.isolation_profile.as_deref(),
    );
    contract.backend_kind = "firecracker".into();
    contract.overhead = RuntimeOverhead {
        generation: 1,
        guest_memory_bytes: 64 * 1024 * 1024,
        host_memory_bytes: 128 * 1024 * 1024,
        cpu_millis: 50,
        max_vcpus: 2,
    };
    let resources = contract
        .overhead
        .reserve(task.cpu_millis, task.memory_bytes, true)
        .expect("reserve microVM resources");
    task.execution_assignment = Some(ExecutionAssignment {
        platform: Some(SelectedExecutionPlatform {
            architecture: architecture.into(),
            image_manifest_digest: image_manifest.clone(),
            boot_manifest_digest: Some(boot_manifest.clone()),
        }),
        contract,
        resources,
    });
    task.resolved_execution = Some(ResolvedExecution {
        source_reference: task.image.clone(),
        image_digest: image_digest.clone(),
        boot_bundle_reference: Some(boot_bundle.clone()),
        preparation_format: 1,
        sandbox_policy: Some(RuntimeSandboxPolicy {
            network: RuntimeSandboxNetworkMode::Blocked,
            ..Default::default()
        }),
        image_platforms: vec![ImagePlatformManifest {
            architecture: architecture.into(),
            manifest_digest: image_manifest.clone(),
            boot_manifest_digest: Some(boot_manifest.clone()),
        }],
    });
    task.sandbox_policy = Some(RuntimeSandboxPolicy::default());

    task.gpu = mantissa_client::gpu::GpuRequest {
        count: 1,
        model: "H100".into(),
        min_memory_bytes: 70 << 30,
        min_compute_capability: "9.0".parse().unwrap(),
    };
    task.gpu_device_ids = vec!["GPU-test".into()];
    task.termination_grace_period_secs = Some(45);
    task.pre_stop_command = Some(vec!["sh".into(), "-c".into(), "sync; echo done".into()]);
    task.restart_policy = Some(WorkloadRestartPolicy {
        name: WorkloadRestartPolicyKind::OnFailure,
        max_retry_count: Some(4),
    });
    task.liveness = Some(WorkloadLivenessProbe {
        kind: WorkloadLivenessProbeKind::Tcp,
        command: Vec::new(),
        port: 8080,
        path: None,
        interval_ms: 2000,
        timeout_ms: 300,
        failure_threshold: 2,
        start_period_ms: 1000,
    });

    task.networks = vec![network_id];
    task.volumes = vec![WorkloadVolumeMount {
        volume_id,
        volume_name: "data".into(),
        target: "/data".into(),
        read_only: true,
    }];
    task.ports = vec![WorkloadPortBinding {
        name: "dns".into(),
        target_port: 53,
        host_port: 1053,
        host_ip: "::1".into(),
        protocol: WorkloadPortProtocol::Udp,
    }];
    task.env = vec![
        WorkloadEnvironmentVariable {
            name: "EMPTY".into(),
            value: Some(String::new()),
            secret: None,
        },
        WorkloadEnvironmentVariable {
            name: "PASSWORD".into(),
            value: Some("must-not-appear".into()),
            secret: Some(WorkloadSecretReference {
                name: "database".into(),
                version_id: Some(version_id),
            }),
        },
    ];
    task.registry_auth = Some(WorkloadSecretReference {
        name: "application-registry".into(),
        version_id: Some(version_id),
    });
    task.secret_files = vec![WorkloadSecretFile {
        path: "/run/secrets/database".into(),
        secret: WorkloadSecretReference {
            name: "database".into(),
            version_id: None,
        },
        mode: Some(0o440),
        ownership: FilesystemOwnership::FsGroup { gid: 2000 },
        path_env_name: Some("DATABASE_FILE".into()),
    }];
    harness
        .node()
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), task.into())
        .await
        .expect("seed task configuration");

    let (status, value) = harness
        .json_request(Method::GET, &format!("/v1/tasks/{task_id}"), true, None)
        .await;

    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["tty"], true);
    assert_eq!(value["execution_platform"], "microvm");
    assert_eq!(value["isolation_mode"], "sandboxed");
    assert_eq!(value["isolation_profile"], "sandbox");
    assert_eq!(
        value["execution_metadata"],
        json!({
            "backend_kind": "firecracker",
            "architecture": architecture,
            "image_digest": image_digest,
            "image_manifest_digest": image_manifest,
            "boot_bundle_reference": boot_bundle,
            "boot_manifest_digest": boot_manifest,
            "preparation_format": 1,
            "sandbox_policy": {
                "working_directory": null,
                "filesystem": [],
                "network": "blocked"
            }
        })
    );
    assert_eq!(
        value["gpu"],
        json!({
            "count": 1,
            "model": "H100",
            "min_memory": "70GiB",
            "min_compute_capability": "9.0"
        })
    );
    assert_eq!(value["gpu_device_ids"], json!(["GPU-test"]));
    assert_eq!(value["termination_grace_period_secs"], 45);
    assert_eq!(
        value["pre_stop_command"],
        json!(["sh", "-c", "sync; echo done"])
    );
    assert_eq!(
        value["restart_policy"],
        json!({
            "name": "on_failure",
            "max_retry_count": 4
        })
    );
    assert_eq!(
        value["liveness"],
        json!({
            "kind": "tcp",
            "command": [],
            "port": 8080,
            "path": null,
            "interval_ms": 2000,
            "timeout_ms": 300,
            "failure_threshold": 2,
            "start_period_ms": 1000
        })
    );

    assert_eq!(value["networks"], json!([network_id.to_string()]));
    assert_eq!(
        value["registry_auth"],
        json!({
            "name": "application-registry",
            "version": version_id.to_string(),
        })
    );
    assert_eq!(
        value["volumes"],
        json!([{
            "volume_id": volume_id.to_string(),
            "volume_name": "data",
            "target": "/data",
            "read_only": true
        }])
    );
    assert_eq!(
        value["ports"],
        json!([{
            "name": "dns",
            "host_ip": "::1",
            "host_port": 1053,
            "target_port": 53,
            "protocol": "udp"
        }])
    );
    assert_eq!(
        value["env"],
        json!([
            {
                "name": "EMPTY",
                "value": "",
                "secret": null
            },
            {
                "name": "PASSWORD",
                "value": null,
                "secret": {
                    "name": "database",
                    "version": version_id.to_string()
                }
            }
        ])
    );
    assert_eq!(
        value["secret_files"],
        json!([{
            "path": "/run/secrets/database",
            "secret": {
                "name": "database",
                "version": null
            },
            "mode": 288,
            "ownership": {
                "kind": "fs_group",
                "uid": null,
                "gid": 2000
            },
            "path_env_name": "DATABASE_FILE"
        }])
    );
    assert!(!value.to_string().contains("must-not-appear"));
});

local_test!(rest_task_logs_reject_invalid_tail_query, {
    let harness = RestTestHarness::new().await;
    let (status, value) = harness
        .json_request(
            Method::GET,
            "/v1/tasks/rest-task-logs/logs?tail=never",
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");

    let (status, value) = harness
        .json_request(
            Method::GET,
            "/v1/tasks/rest-task-logs/logs?tail=1&extra=true",
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");
});

local_test!(rest_task_logs_stream_worker_errors_as_ndjson, {
    let harness = RestTestHarness::new().await;

    let (status, headers, body) = harness
        .text_request(
            Method::GET,
            "/v1/tasks/missing-task/logs?tail=1",
            true,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .expect("content type")
            .to_str()
            .expect("content type text"),
        "application/x-ndjson"
    );
    let event: Value = serde_json::from_str(body.trim()).expect("log error event JSON");
    assert_eq!(event["type"], "error");
});

local_test!(rest_task_logs_streams_runtime_frames_as_ndjson, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_with_runtime_backend(backend.clone()).await;
    let task_id = Uuid::new_v4();
    seed_stream_task(
        &harness,
        task_id,
        "rest-task-log-stream",
        WorkloadPhase::Running,
    )
    .await;
    backend
        .seed_frames(
            task_id,
            vec![
                RuntimeLogFrame {
                    stream: RuntimeLogStream::StdOut,
                    message: b"first line\n".to_vec(),
                },
                RuntimeLogFrame {
                    stream: RuntimeLogStream::StdErr,
                    message: b"second line\n".to_vec(),
                },
            ],
        )
        .await;

    let (status, headers, body) = harness
        .text_request(
            Method::GET,
            &format!("/v1/tasks/{task_id}/logs?follow=true&tail=5&timestamps=true"),
            true,
            None,
        )
        .await;

    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .expect("content type")
            .to_str()
            .expect("content type text"),
        "application/x-ndjson"
    );
    let events = body
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("log event JSON"))
        .collect::<Vec<_>>();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["type"], "frame");
    assert_eq!(events[0]["stream"], "stdout");
    assert_eq!(event_data(&events[0]), b"first line\n");
    assert_eq!(events[1]["type"], "frame");
    assert_eq!(events[1]["stream"], "stderr");
    assert_eq!(event_data(&events[1]), b"second line\n");
    assert_eq!(
        backend.log_calls.lock().await.clone(),
        vec![(
            runtime_handle(task_id),
            RuntimeLogsOptions {
                follow: true,
                stdout: true,
                stderr: true,
                timestamps: true,
                tail: "5".to_string(),
            }
        )]
    );
});

/// Wait for the first output frame so disconnect tests exercise a live attachment.
async fn open_attachment(
    harness: &RestTestHarness,
    backend: &StaticTaskStreamsRuntimeBackend,
) -> (Uuid, RestTestListener, RestWebSocket) {
    let id = Uuid::new_v4();
    seed_stream_task(harness, id, "attachment", WorkloadPhase::Running).await;
    backend
        .seed_frames(
            id,
            vec![RuntimeLogFrame {
                stream: RuntimeLogStream::StdOut,
                message: b"attached".to_vec(),
            }],
        )
        .await;

    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/tasks/{id}/attach"));
    let (mut socket, _) = connect_websocket(url, &harness.rest_token).await;
    let frame = next_websocket_json(&mut socket).await;
    assert_eq!(event_data(&frame), b"attached");

    (id, listener, socket)
}

// Disconnecting must detach from the running task without sending EOF.
local_test!(rest_task_attach_disconnect_preserves_stdin, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let (id, listener, mut socket) = open_attachment(&harness, &backend).await;

    socket.send(Message::Close(None)).await.expect("detach");
    assert!(matches!(socket.next().await, Some(Ok(Message::Close(_)))));

    backend.expect_disconnect(id).await;
    listener.shutdown().await;
});

// A blocked attach write must not keep the runtime alive after the client disconnects.
local_test!(rest_task_attach_disconnect_with_blocked_input, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::with_paused_input());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let (id, listener, mut socket) = open_attachment(&harness, &backend).await;

    fill_stdin(&mut socket).await;
    drop(socket);

    backend.expect_disconnect(id).await;
    listener.shutdown().await;
});

// A slow task must receive all queued input in order before an explicit EOF.
local_test!(rest_task_attach_resumes_after_backpressure, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::with_paused_input());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let (id, listener, mut socket) = open_attachment(&harness, &backend).await;

    fill_stdin(&mut socket).await;
    socket
        .send(close_input_message())
        .await
        .expect("close stdin");
    backend.pause_input.as_ref().unwrap().notify_one();

    let end = next_websocket_json(&mut socket).await;
    assert_eq!(end["type"], "end", "{end}");

    let chunks = backend
        .inputs
        .lock()
        .await
        .remove(&runtime_handle(id))
        .expect("task received EOF");
    assert_eq!(chunks.len(), STDIN_CHUNKS);
    for (index, chunk) in chunks.iter().enumerate() {
        let RuntimeExecInput::Data(bytes) = chunk else {
            panic!("expected data at chunk {index}");
        };

        assert_eq!(bytes.len(), STDIN_CHUNK_SIZE);
        assert!(
            bytes.iter().all(|&b| b == index as u8),
            "out of order chunk {index}"
        );
    }

    listener.shutdown().await;
});

local_test!(rest_task_attach_websocket_streams_frames_and_input, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_with_runtime_backend(backend.clone()).await;
    let task_id = Uuid::new_v4();
    seed_stream_task(
        &harness,
        task_id,
        "rest-task-attach-stream",
        WorkloadPhase::Running,
    )
    .await;
    backend
        .seed_frames(
            task_id,
            vec![
                RuntimeLogFrame {
                    stream: RuntimeLogStream::Console,
                    message: b"welcome\n".to_vec(),
                },
                RuntimeLogFrame {
                    stream: RuntimeLogStream::StdErr,
                    message: b"attached\n".to_vec(),
                },
            ],
        )
        .await;
    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!(
        "/v1/tasks/{task_id}/attach?logs=true&stream=true&stdin=true&stdout=true&stderr=true&detach_keys=ctrl-p%2Cctrl-q&tty_width=80&tty_height=24"
    ));

    let (mut socket, response) = connect_websocket(url, &harness.rest_token).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let first = next_websocket_json(&mut socket).await;
    let second = next_websocket_json(&mut socket).await;
    socket
        .send(input_message(b"echo cluster attach\n"))
        .await
        .expect("send attach input");
    socket
        .send(close_input_message())
        .await
        .expect("close attach input");
    let end = next_websocket_json(&mut socket).await;

    assert_eq!(first["type"], "frame");
    assert_eq!(first["stream"], "console");
    assert_eq!(event_data(&first), b"welcome\n");
    assert_eq!(second["type"], "frame");
    assert_eq!(second["stream"], "stderr");
    assert_eq!(event_data(&second), b"attached\n");
    assert_eq!(end["type"], "end");
    assert_eq!(
        backend.attach_calls.lock().await.clone(),
        vec![(
            runtime_handle(task_id),
            RuntimeAttachOptions {
                logs: true,
                stream: true,
                stdin: true,
                stdout: true,
                stderr: true,
                detach_keys: Some("ctrl-p,ctrl-q".to_string()),
                tty: false,
                tty_width: Some(80),
                tty_height: Some(24),
            }
        )]
    );
    assert_eq!(
        backend
            .inputs
            .lock()
            .await
            .get(&runtime_handle(task_id))
            .cloned()
            .unwrap_or_default(),
        vec![RuntimeExecInput::Data(b"echo cluster attach\n".to_vec())]
    );
    listener.shutdown().await;
});

local_test!(rest_task_exec_websocket_streams_frames_input_and_result, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_with_runtime_backend(backend.clone()).await;
    let task_id = Uuid::new_v4();
    seed_stream_task(
        &harness,
        task_id,
        "rest-task-exec-stream",
        WorkloadPhase::Running,
    )
    .await;
    backend
        .seed_frames(
            task_id,
            vec![
                RuntimeLogFrame {
                    stream: RuntimeLogStream::Console,
                    message: b"/ # ".to_vec(),
                },
                RuntimeLogFrame {
                    stream: RuntimeLogStream::StdOut,
                    message: b"exec ready\n".to_vec(),
                },
            ],
        )
        .await;
    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!(
        "/v1/tasks/{task_id}/exec?command=%5B%22sh%22%2C%22-c%22%2C%22echo%20exec%20ready%22%5D&stdin=true&stdout=true&stderr=true&detach_keys=ctrl-p%2Cctrl-q"
    ));

    let (mut socket, response) = connect_websocket(url, &harness.rest_token).await;
    assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
    let mut events = Vec::new();
    events.push(next_websocket_json(&mut socket).await);
    events.push(next_websocket_json(&mut socket).await);
    socket
        .send(input_message(b"echo cluster exec\n"))
        .await
        .expect("send exec input");
    socket
        .send(close_input_message())
        .await
        .expect("close exec input");
    events.push(next_websocket_json(&mut socket).await);
    events.push(next_websocket_json(&mut socket).await);

    assert!(events.iter().any(|event| {
        event["type"] == "frame" && event["stream"] == "console" && event_data(event) == b"/ # "
    }));
    assert!(events.iter().any(|event| {
        event["type"] == "frame"
            && event["stream"] == "stdout"
            && event_data(event) == b"exec ready\n"
    }));
    assert!(
        events
            .iter()
            .any(|event| event["type"] == "result" && event["exit_code"] == 0)
    );
    assert!(events.iter().any(|event| event["type"] == "end"));
    assert_eq!(
        backend.exec_calls.lock().await.clone(),
        vec![(
            runtime_handle(task_id),
            RuntimeExecOptions {
                interrupt_on_disconnect: false,
                command: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "echo exec ready".to_string(),
                ],
                stdin: true,
                stdout: true,
                stderr: true,
                tty: false,
                detach_keys: Some("ctrl-p,ctrl-q".to_string()),
                tty_width: None,
                tty_height: None,
            }
        )]
    );
    assert_eq!(
        backend
            .inputs
            .lock()
            .await
            .get(&runtime_handle(task_id))
            .cloned()
            .unwrap_or_default(),
        vec![RuntimeExecInput::Data(b"echo cluster exec\n".to_vec())]
    );
    listener.shutdown().await;
});

// A command can exit while a slow WebSocket reader still has output to drain.
local_test!(rest_task_exec_drains_output_after_exit, {
    let backend = Arc::new(StaticTaskStreamsRuntimeBackend::default());
    let harness = RestTestHarness::new_without_background_tasks(backend.clone()).await;
    let id = Uuid::new_v4();
    seed_stream_task(&harness, id, "slow-reader", WorkloadPhase::Running).await;

    // Block the socket writer with one large frame. The small lines that follow
    // fit in the RPC flow control window but overflow the WebSocket event queue.
    const LARGE_FRAME_SIZE: usize = 4 * 1024 * 1024;
    let mut frames = vec![RuntimeLogFrame {
        stream: RuntimeLogStream::StdOut,
        message: vec![b'x'; LARGE_FRAME_SIZE],
    }];
    frames.extend((1..=512).map(|line| RuntimeLogFrame {
        stream: RuntimeLogStream::StdOut,
        message: format!("line {line}\n").into_bytes(),
    }));
    let frame_count = frames.len();
    backend.seed_frames(id, frames).await;

    let listener = harness.start_listener().await;
    let url = listener.ws_url(&format!("/v1/tasks/{id}/exec?command=cat&stdin=false"));
    let (mut socket, _) = connect_websocket(url, &harness.rest_token).await;

    tokio::time::timeout(Duration::from_secs(5), backend.stream_finished.cancelled())
        .await
        .expect("command should exit before the client starts reading");

    let mut received = 0;
    let mut result_seen = false;
    let mut end_seen = false;
    while !result_seen || !end_seen {
        let event = tokio::time::timeout(Duration::from_secs(5), next_websocket_json(&mut socket))
            .await
            .expect("exec stopped sending output before both end and result arrived");

        match event["type"].as_str() {
            Some("frame") => {
                let data = event_data(&event);
                if received == 0 {
                    assert_eq!(data.len(), LARGE_FRAME_SIZE);
                } else {
                    let line = String::from_utf8(data).expect("expected a line of text");
                    assert_eq!(line, format!("line {received}\n"));
                }

                received += 1;
            }
            Some("result") => {
                assert_eq!(event["exit_code"], 0);
                result_seen = true;
            }
            Some("end") => {
                assert_eq!(received, frame_count, "output ended before the last line");
                end_seen = true;
            }
            _ => panic!("unexpected exec event {event}"),
        }
    }

    let close = tokio::time::timeout(Duration::from_secs(5), socket.next())
        .await
        .expect("exec socket stayed open after end and result");
    assert!(matches!(close, Some(Ok(Message::Close(_)))));

    listener.shutdown().await;
});

local_test!(rest_tasks_return_not_found_for_unknown_selector, {
    let harness = RestTestHarness::new().await;

    let (status, value) = harness
        .json_request(Method::GET, "/v1/tasks/missing-task", true, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["code"], "not_found");

    let (status, value) = harness
        .json_request(Method::POST, "/v1/tasks/missing-task/stop", true, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(value["code"], "not_found");
});

local_test!(rest_tasks_stop_started_task_by_id, {
    let harness = RestTestHarness::new().await;
    let (task_id, _value) = start_task(&harness, "rest-task-stop").await;

    let (status, value) = harness
        .json_request(
            Method::POST,
            &format!("/v1/tasks/{task_id}/stop"),
            true,
            None,
        )
        .await;
    if status != StatusCode::OK {
        panic!("stop failed with status={status}; body={value}");
    }
    assert_eq!(value["id"], task_id);
});

local_test!(rest_tasks_stop_preserves_exact_name_selection, {
    // Stop background cleanup before seeding so both stopped tasks remain selectable.
    let harness =
        RestTestHarness::new_without_background_tasks(new_in_memory_runtime_backend()).await;
    let named_task_id = Uuid::from_u128(1);
    let prefix_task_id = Uuid::parse_str("abcdef12-0000-4000-8000-000000000002").unwrap();
    seed_stream_task(&harness, named_task_id, "abcdef12", WorkloadPhase::Stopped).await;
    seed_stream_task(
        &harness,
        prefix_task_id,
        "other-task",
        WorkloadPhase::Stopped,
    )
    .await;

    let (status, value) = harness
        .json_request(Method::POST, "/v1/tasks/abcdef12/stop", true, None)
        .await;

    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["id"], named_task_id.to_string());
    assert_eq!(value["name"], "abcdef12");
});

local_test!(rest_tasks_reject_invalid_start_body, {
    let harness = RestTestHarness::new().await;

    let (status, value) = harness
        .raw_json_request(
            Method::POST,
            "/v1/tasks",
            true,
            Some("{"),
            Some("application/json"),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");

    let (status, value) = harness
        .json_request(
            Method::POST,
            "/v1/tasks",
            true,
            Some(json!({"name": "", "image": "alpine:3.20", "extra": true})),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["code"], "bad_request");
});
