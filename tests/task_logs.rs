#[macro_use]
mod common;

use async_trait::async_trait;
use capnp_rpc::new_client as capnp_new_client;
use chrono::Utc;
use common::testkit::{RuntimeBackendOverrideGuard, TestNode};
use mantissa::runtime::types::{
    RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities, RuntimeCreateRequest,
    RuntimeError, RuntimeInfo, RuntimeListScope, RuntimeLogFrame, RuntimeLogStream,
    RuntimeLogsOptions, RuntimeNetworkConfig, RuntimeResult,
};
use mantissa::task::types::{TaskValue, TaskValueDraft};
use mantissa::workload::model::WorkloadPhase;
use mantissa_protocol::task::task_log_sink;
use mantissa_store::uuid_key::UuidKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;

type LogCall = (String, RuntimeLogsOptions);
type CapturedTaskLogFrames = Arc<AsyncMutex<Vec<(String, Vec<u8>)>>>;

#[derive(Clone, Default)]
struct StaticLogsRuntimeBackend {
    frames: Arc<AsyncMutex<HashMap<String, Vec<RuntimeLogFrame>>>>,
    calls: Arc<AsyncMutex<Vec<LogCall>>>,
    hold_follow: bool,
    follow_started: Arc<tokio::sync::Notify>,
    follow_finished: Arc<tokio::sync::Notify>,
}

struct FinishedReader(Arc<tokio::sync::Notify>);

impl Drop for FinishedReader {
    /// Reports that the runtime reader was dropped even if it never emitted a frame.
    fn drop(&mut self) {
        self.0.notify_one();
    }
}

#[async_trait]
impl RuntimeBackend for StaticLogsRuntimeBackend {
    fn capabilities(&self) -> RuntimeCapabilities {
        RuntimeCapabilities {
            logs: true,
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

    /// Leaves inventory empty so this fixture isolates log streaming from runtime repair.
    async fn list_instances(
        &self,
        _scope: RuntimeListScope,
    ) -> Result<Vec<RuntimeInfo>, RuntimeError> {
        Ok(Vec::new())
    }

    async fn inspect_instance(&self, container_id: &str) -> Result<RuntimeInfo, RuntimeError> {
        Err(RuntimeError::NotFound(container_id.to_string()))
    }

    async fn pull_image(
        &self,
        _image: &str,
        _registry_auth: Option<&mantissa::runtime::registry_auth::RegistryAuth>,
    ) -> Result<(), RuntimeError> {
        Ok(())
    }

    /// Supplies seeded frames or holds a quiet reader open to check cancellation.
    async fn stream_instance_logs(
        &self,
        container_id: &str,
        options: &RuntimeLogsOptions,
        logs_tx: tokio::sync::mpsc::Sender<RuntimeLogFrame>,
    ) -> Result<(), RuntimeError> {
        self.calls
            .lock()
            .await
            .push((container_id.to_string(), options.clone()));

        if self.hold_follow && options.follow {
            let _finished = FinishedReader(self.follow_finished.clone());
            self.follow_started.notify_one();
            std::future::pending::<()>().await;
        }

        let frames = self
            .frames
            .lock()
            .await
            .get(container_id)
            .cloned()
            .unwrap_or_default();
        for frame in frames {
            if logs_tx.send(frame).await.is_err() {
                return Ok(());
            }
        }

        Ok(())
    }
}

#[derive(Clone, Default)]
struct CollectingTaskLogSink {
    frames: CapturedTaskLogFrames,
}

impl task_log_sink::Server for CollectingTaskLogSink {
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
        state: WorkloadPhase::Failed,
        phase_reason: Some("completed".to_string()),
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
        last_terminal_observed_launch: Some(1),
    })
}

local_test!(task_logs_cancellation_stops_quiet_runtime_reader, {
    let backend = Arc::new(StaticLogsRuntimeBackend {
        hold_follow: true,
        ..StaticLogsRuntimeBackend::default()
    });
    let _guard = RuntimeBackendOverrideGuard::install(backend.clone());
    let node = TestNode::new().await;
    let task_id = Uuid::new_v4();
    let task = replicated_task_value(task_id, node.id(), "owner-node");
    node.node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), task.into())
        .await
        .expect("seed task");

    let socket_dir = tempfile::tempdir().expect("create socket directory");
    let socket = socket_dir.path().join("mantissa.sock");
    node.node
        .start_local_admin_socket_at(socket.clone())
        .await
        .expect("start socket");
    let config = mantissa_client::config::ClientConfig {
        socket: Some(socket),
        ..Default::default()
    };
    let reader = tokio::task::spawn_local(async move {
        let options = mantissa_client::tasks::TaskLogsOptions {
            follow: true,
            tail: "0",
            stdout: false,
            stderr: false,
            timestamps: false,
        };
        let sink = capnp_new_client(CollectingTaskLogSink::default());

        mantissa_client::tasks::logs_with_sink(&config, &task_id.to_string(), &options, sink).await
    });

    tokio::time::timeout(Duration::from_secs(5), backend.follow_started.notified())
        .await
        .expect("runtime reader starts");
    reader.abort();
    assert!(
        reader
            .await
            .expect_err("reader is cancelled")
            .is_cancelled()
    );

    tokio::time::timeout(Duration::from_secs(5), backend.follow_finished.notified())
        .await
        .expect("quiet runtime reader stops on cancellation");
});

local_test!(task_logs_relay_over_tcp_sessions, {
    let owner_manager = Arc::new(StaticLogsRuntimeBackend::default());
    let requester_manager = Arc::new(StaticLogsRuntimeBackend::default());
    let install_index = Arc::new(AtomicUsize::new(0));
    let owner_for_factory = owner_manager.clone();
    let requester_for_factory = requester_manager.clone();
    let index_for_factory = install_index.clone();
    let _guard = RuntimeBackendOverrideGuard::install_factory(Arc::new(move || {
        match index_for_factory.fetch_add(1, Ordering::SeqCst) {
            0 => owner_for_factory.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
            1 => requester_for_factory.clone() as Arc<dyn RuntimeBackend + Send + Sync>,
            _ => Arc::new(StaticLogsRuntimeBackend::default()),
        }
    }));

    let owner = match TestNode::try_new_tcp_with_tick_ms(100).await {
        Ok(node) => node,
        Err(err) => {
            let msg = err.to_string();
            if msg.contains("Operation not permitted") {
                eprintln!("skipping task_logs_relay_over_tcp_sessions: {msg}");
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
                eprintln!("skipping task_logs_relay_over_tcp_sessions: {msg}");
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
    let task_value = replicated_task_value(task_id, owner.id(), "owner-node");
    owner
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), task_value.clone().into())
        .await
        .expect("seed owner workload store");
    requester
        .node
        .stores
        .workloads
        .upsert(&UuidKey::from(task_id), task_value.into())
        .await
        .expect("seed requester workload store");

    owner_manager.frames.lock().await.insert(
        format!("mantissa-{task_id}"),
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
    );

    let sink = CollectingTaskLogSink::default();
    let sink_frames = sink.frames.clone();
    let sink_client = capnp_new_client(sink);
    let selector = task_id
        .to_string()
        .split('-')
        .next()
        .expect("uuid prefix")
        .to_string();
    let mut request = requester.node.clients.cluster.task.logs_request();
    {
        let mut builder = request.get().init_request();
        builder.set_selector(&selector);
        let mut options = builder.reborrow().init_options();
        options.set_follow(true);
        options.set_stdout(true);
        options.set_stderr(true);
        options.set_timestamps(true);
        options.set_tail("5");
        builder.set_sink(sink_client);
    }
    request
        .send()
        .promise
        .await
        .expect("relay log request should succeed");

    assert_eq!(
        owner_manager.calls.lock().await.clone(),
        vec![(
            format!("mantissa-{task_id}"),
            RuntimeLogsOptions {
                follow: true,
                stdout: true,
                stderr: true,
                timestamps: true,
                tail: "5".to_string(),
            },
        )]
    );
    assert_eq!(
        sink_frames.lock().await.clone(),
        vec![
            ("stdout".to_string(), b"first line\n".to_vec()),
            ("stderr".to_string(), b"second line\n".to_vec()),
        ]
    );
});
