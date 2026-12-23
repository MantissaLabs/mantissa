#[macro_use]
mod common;

use async_trait::async_trait;
use capnp_rpc::new_client as capnp_new_client;
use chrono::Utc;
use common::testkit::{RuntimeBackendOverrideGuard, TestNode};
use mantissa::runtime::types::{
    RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities, RuntimeCreateRequest,
    RuntimeError, RuntimeExecInput, RuntimeExecOptions, RuntimeExecResult, RuntimeInfo,
    RuntimeListScope, RuntimeLogFrame, RuntimeLogStream, RuntimeNetworkConfig, RuntimeResult,
    RuntimeStateInfo,
};
use mantissa::task::types::{TaskValue, TaskValueDraft};
use mantissa::workload::model::WorkloadPhase;
use mantissa_protocol::task::task_log_sink;
use mantissa_store::uuid_key::UuidKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use uuid::Uuid;

type ExecCall = (String, RuntimeExecOptions);
type CapturedTaskFrames = Arc<AsyncMutex<Vec<(String, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct StaticExecRuntimeBackend {
    frames: Arc<AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>>,
    calls: Arc<AsyncMutex<Vec<ExecCall>>>,
    inputs: Arc<AsyncMutex<HashMap<String, Vec<RuntimeExecInput>>>>,
}

#[async_trait]
impl RuntimeBackend for StaticExecRuntimeBackend {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            interactive_exec: true,
            ..RuntimeCapabilities::default()
        }
    }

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

    async fn stop_instance(
        &self,
        _container_id: &str,
        _timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    async fn restart_instance(
        &self,
        _container_id: &str,
        _timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    async fn remove_instance(
        &self,
        _container_id: &str,
        _force: bool,
        _remove_volumes: bool,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Leaves inventory empty so this fixture isolates exec from periodic runtime repair.
    async fn list_instances(
        &self,
        _scope: RuntimeListScope,
    ) -> Result<Vec<RuntimeInfo>, RuntimeError> {
        Ok(Vec::new())
    }

    async fn inspect_instance(&self, container_id: &str) -> Result<RuntimeInfo, RuntimeError> {
        let exists = self.frames.lock().await.contains_key(container_id);
        if !exists {
            return Err(RuntimeError::NotFound(container_id.to_string()));
        }

        Ok(RuntimeInfo {
            id: container_id.to_string(),
            name: container_id.to_string(),
            state: RuntimeStateInfo {
                raw_status: Some("running".to_string()),
                running: Some(true),
                pid: Some(1000),
                ..Default::default()
            },
            ..Default::default()
        })
    }

    async fn pull_image(
        &self,
        _image: &str,
        _registry_auth: Option<&mantissa::runtime::registry_auth::RegistryAuth>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Record the worker's input in order so the relay test can detect lost writes.
    async fn exec_instance_stream(
        &self,
        container_id: &str,
        options: &RuntimeExecOptions,
        output_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
        mut input_rx: tokio::sync::mpsc::Receiver<RuntimeExecInput>,
    ) -> Result<RuntimeExecResult, RuntimeError> {
        self.calls
            .lock()
            .await
            .push((container_id.to_string(), options.clone()));

        let frames = self
            .frames
            .lock()
            .await
            .get(container_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if output_tx.send(frame).await.is_err() {
                return Ok(RuntimeExecResult { exit_code: None });
            }
        }

        let mut chunks = Vec::new();
        while let Some(chunk) = input_rx.recv().await {
            chunks.push(chunk);
        }
        self.inputs
            .lock()
            .await
            .insert(container_id.to_string(), chunks);
        Ok(RuntimeExecResult { exit_code: Some(0) })
    }
}

#[derive(Clone)]
struct CollectingTaskExecSink {
    frames: CapturedTaskFrames,
    ended: Arc<Notify>,
}

impl Default for CollectingTaskExecSink {
    fn default() -> Self {
        Self {
            frames: Arc::new(AsyncMutex::new(Vec::new())),
            ended: Arc::new(Notify::new()),
        }
    }
}

impl task_log_sink::Server for CollectingTaskExecSink {
    async fn push_frame(
        self: std::rc::Rc<Self>,
        params: task_log_sink::PushFrameParams,
    ) -> Result<(), capnp::Error> {
        let frame = params.get()?.get_frame()?;
        let stream = frame
            .get_stream()
            .map_err(|_| capnp::Error::failed("unknown task log stream".into()))?;
        let bytes = frame.get_data()?.to_owned();
        let label = match stream {
            mantissa_protocol::task::TaskLogStream::Stdout => "stdout",
            mantissa_protocol::task::TaskLogStream::Stderr => "stderr",
            mantissa_protocol::task::TaskLogStream::Console => "console",
        };
        self.frames
            .lock()
            .await
            .push((label.to_string(), bytes.as_slice().to_vec()));
        Ok(())
    }

    async fn end(
        self: std::rc::Rc<Self>,
        _params: task_log_sink::EndParams,
        _results: task_log_sink::EndResults,
    ) -> Result<(), capnp::Error> {
        self.ended.notify_one();
        Ok(())
    }
}

/// Builds a stable replicated task value owned by `owner_id` for RPC relay tests.
fn replicated_task_value(task_id: Uuid, owner_id: Uuid, owner_name: &str) -> TaskValue {
    TaskValue::new(TaskValueDraft {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id: task_id,
        name: "demo-task".to_string(),
        image: "img".to_string(),
        execution_platform: mantissa::workload::model::ExecutionPlatform::Oci,
        isolation_mode: mantissa::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state: WorkloadPhase::Running,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: vec!["/bin/demo".to_string()],
        tty: false,
        node_id: owner_id,
        node_name: owner_name.to_string(),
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

// A paste spanning multiple RPC windows must reach the owner in order before EOF.
local_test!(task_exec_relay_over_tcp_sessions, {
    let owner_manager = Arc::new(StaticExecRuntimeBackend::default());
    let requester_manager = Arc::new(StaticExecRuntimeBackend::default());
    let install_index = Arc::new(AtomicUsize::new(0));
    let owner_for_factory = owner_manager.clone();
    let requester_for_factory = requester_manager.clone();
    let index_for_factory = install_index.clone();
    let _guard = RuntimeBackendOverrideGuard::install_factory(Arc::new(move || {
        match index_for_factory.fetch_add(1, Ordering::SeqCst) {
            0 => owner_for_factory.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
            1 => requester_for_factory.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
            _ => Arc::new(StaticExecRuntimeBackend::default()),
        }
    }));

    let owner = match TestNode::try_new_tcp_with_tick_ms(100).await {
        Ok(node) => node,
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("Operation not permitted") {
                eprintln!("skipping task_exec_relay_over_tcp_sessions: {msg}");
                return;
            }
            panic!("failed to start owner node: {msg}");
        }
    };
    let requester = match TestNode::try_new_tcp_with_tick_ms(100).await {
        Ok(node) => node,
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("Operation not permitted") {
                eprintln!("skipping task_exec_relay_over_tcp_sessions: {msg}");
                return;
            }
            panic!("failed to start requester node: {msg}");
        }
    };

    requester
        .join(&owner)
        .await
        .expect("join requester to owner");
    owner
        .assert_cluster_size(2, "owner should see requester")
        .await;
    requester
        .assert_cluster_size(2, "requester should see owner")
        .await;

    let task_id = Uuid::new_v4();
    let owner_value = replicated_task_value(task_id, owner.id(), "owner-node");
    owner
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), owner_value.clone().into())
        .await
        .expect("store task on owner");
    requester
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), owner_value.into())
        .await
        .expect("store task on requester");

    owner_manager.frames.lock().await.insert(
        format!("mantissa-{task_id}"),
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
    );

    let sink = CollectingTaskExecSink::default();
    let sink_frames = sink.frames.clone();
    let sink_done = sink.ended.clone();
    let sink_client = capnp_new_client(sink);
    let selector = task_id
        .to_string()
        .split('-')
        .next()
        .expect("uuid prefix")
        .to_string();
    let mut request = requester.node.clients.cluster.task.exec_request();
    {
        let mut builder = request.get().init_request();
        builder.set_selector(&selector);
        let mut options = builder.reborrow().init_options();
        let mut command = options.reborrow().init_command(3);
        command.set(0, "sh");
        command.set(1, "-c");
        command.set(2, "echo exec ready");
        options.set_stdin(true);
        options.set_stdout(true);
        options.set_stderr(true);
        options.set_tty(false);
        options.set_detach_keys("ctrl-p,ctrl-q");
        builder.set_sink(sink_client);
    }
    let response = request
        .send()
        .promise
        .await
        .expect("exec relay request should succeed");
    let session = response
        .get()
        .expect("exec response")
        .get_session()
        .expect("exec session");

    let input = mantissa_client::tasks::TaskInput::for_exec(&session)
        .await
        .expect("open exec input");
    let resize = input.resize(90, 32).await;
    assert!(resize.is_err(), "a non-terminal exec accepted a resize");

    let script = (0..16_384)
        .map(|line| format!("echo {line}\n"))
        .collect::<String>();

    tokio::time::timeout(Duration::from_secs(5), async {
        input.push(script.as_bytes()).await.expect("send script");
        input.close().await.expect("close exec input");
    })
    .await
    .expect("exec stopped accepting input during a large paste");

    let wait = session
        .wait_result_request()
        .send()
        .promise
        .await
        .expect("wait for exec result");
    let wait = wait.get().expect("exec result payload");
    assert!(wait.get_has_exit_code());
    assert_eq!(wait.get_exit_code(), 0);

    if tokio::time::timeout(Duration::from_secs(5), sink_done.notified())
        .await
        .is_err()
    {
        panic!(
            "exec stream should end: calls={:?} inputs={:?} frames={:?}",
            owner_manager.calls.lock().await.clone(),
            owner_manager.inputs.lock().await.clone(),
            sink_frames.lock().await.clone(),
        );
    }

    assert_eq!(
        owner_manager.calls.lock().await.clone(),
        vec![(
            format!("mantissa-{task_id}"),
            RuntimeExecOptions {
                interrupt_on_disconnect: false,
                command: vec![
                    "sh".to_string(),
                    "-c".to_string(),
                    "echo exec ready".to_string()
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

    let chunks = owner_manager
        .inputs
        .lock()
        .await
        .remove(&format!("mantissa-{task_id}"))
        .expect("the runtime received EOF");

    let mut received = Vec::with_capacity(script.len());
    for chunk in chunks {
        let RuntimeExecInput::Data(bytes) = chunk else {
            panic!("a rejected resize reached the runtime");
        };

        received.extend(bytes);
    }

    assert_eq!(received.len(), script.len());
    assert!(
        received == script.as_bytes(),
        "the relay reordered the script"
    );
    assert_eq!(
        sink_frames.lock().await.clone(),
        vec![
            ("console".to_string(), b"/ # ".to_vec()),
            ("stdout".to_string(), b"exec ready\n".to_vec()),
        ]
    );
});
