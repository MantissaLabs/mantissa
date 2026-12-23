#[macro_use]
mod common;

use common::convergence::wait_until;
use common::testkit::{RuntimeBackendOverrideGuard, TestNode, vfio_gpu_worker};
use mantissa::runtime::set::RuntimeSet;
use mantissa::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, InMemoryRuntimeBackend};
use mantissa::runtime::types::{RuntimeBackend, RuntimeListScope};
use mantissa::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode};
use mantissa_client::gpu::GpuRequest;
use mantissa_client::resources::WorkloadResources;
use mantissa_client::sandboxes::{self, Code, CreateSandbox, ExecInput, SandboxError};
use mantissa_net::noise::NoiseKeys;
use mantissa_protocol::sandboxes_capnp::sandboxes::Client;
use mantissa_protocol::task::task_log_sink;
use mantissa_store::database::Database;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;

/// Give each test an independent retry key and a small explicit reservation.
fn submission() -> CreateSandbox {
    CreateSandbox {
        request_id: Uuid::new_v4(),
        execution_platform: "oci".into(),
        image: "busybox:1.37.0".into(),
        resources: WorkloadResources {
            cpu_millis: 250,
            memory_mb: 128,
            gpu: Default::default(),
        },
        timeout_secs: 120,
    }
}

/// Request the worker's only VFIO card using its advertised capabilities.
fn gpu_submission() -> CreateSandbox {
    let mut request = submission();
    request.execution_platform = "microvm".into();
    request.resources.gpu = GpuRequest {
        count: 1,
        model: "H100".into(),
        min_memory_bytes: 70 << 30,
        min_compute_capability: "9.0".parse().expect("valid compute capability"),
    };

    request
}

/// Include the full request in failures so each rejected constraint is identifiable.
async fn assert_rejected(client: &Client, request: &CreateSandbox, expected: Code) {
    let result = sandboxes::create(client, request).await;
    let Err(error) = result else {
        panic!("expected {expected:?} for {request:?}, got {result:?}");
    };

    let failure = error
        .downcast_ref::<SandboxError>()
        .expect("typed sandbox failure");
    assert_eq!(failure.code, expected, "{request:?} failed with {failure}");
}

/// Wait for the helper to apply its policy before interacting with its workspace.
async fn wait_ready(client: &Client, id: Uuid) {
    let ready = wait_until(
        Duration::from_secs(10),
        Duration::from_millis(50),
        || async {
            let current = sandboxes::inspect(client, id)
                .await
                .expect("inspect sandbox");
            assert_ne!(current.state, "failed", "{current:?}");
            current.state == "ready"
        },
    )
    .await;

    assert!(ready, "helper did not become ready");
}

/// Require confirmed removal so an unreachable worker cannot pass a cleanup test.
async fn wait_removed(client: &Client, id: Uuid) {
    let gone = wait_until(
        Duration::from_secs(15),
        Duration::from_millis(100),
        || async {
            sandboxes::inspect(client, id).await.is_err_and(|error| {
                error
                    .downcast_ref::<SandboxError>()
                    .is_some_and(|failure| failure.code == Code::Gone)
            })
        },
    )
    .await;

    assert!(gone, "sandbox was not reclaimed");
}

// A retry, including one concurrent with admission, cannot create a second workspace.
local_test!(sandbox_retries_share_one_workload, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = submission();

    let (first, retry) = tokio::join!(
        sandboxes::create(client, &request),
        sandboxes::create(client, &request)
    );
    let (sandbox, first_replay) = first.expect("create sandbox");
    let (recovered, second_replay) = retry.expect("recover sandbox");

    assert_ne!(first_replay, second_replay);
    assert_eq!(sandbox.id, recovered.id);
    assert_eq!(sandbox.expires_at, recovered.expires_at);
    assert!(sandbox.gpu_device_ids.is_empty());

    let page = sandboxes::list(client, None, 100)
        .await
        .expect("list sandboxes");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, sandbox.id);
    assert!(page.next.is_none());

    request.timeout_secs += 1;
    assert_rejected(client, &request, Code::RequestConflict).await;

    wait_ready(client, sandbox.id).await;

    let mut inspect = node.node.clients.cluster.task.inspect_request();
    inspect.get().set_selector(sandbox.id.to_string());
    let response = inspect.send().promise.await.expect("task lookup");
    assert!(matches!(
        response
            .get()
            .expect("task reply")
            .get_result()
            .expect("task lookup result")
            .which()
            .expect("task lookup outcome"),
        mantissa_protocol::task::task_inspect_result::NotFound(())
    ));

    let stopped = sandboxes::terminate(client, sandbox.id)
        .await
        .expect("terminate sandbox");
    assert_eq!(stopped.expect("stop accepted").state, "stopping");

    let removed = wait_until(
        Duration::from_secs(15),
        Duration::from_millis(100),
        || async {
            sandboxes::terminate(client, sandbox.id)
                .await
                .expect("repeat stop")
                .is_none()
        },
    )
    .await;
    assert!(removed, "worker did not remove the sandbox");

    request.timeout_secs -= 1;
    assert_rejected(client, &request, Code::Gone).await;
});

// Invalid submissions must leave the retry key free and expose no workspace.
local_test!(sandbox_validates_before_placement, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = submission();

    request.resources.memory_mb = u64::MAX;
    assert_rejected(client, &request, Code::InvalidRequest).await;

    request.resources.memory_mb = 128;
    request.timeout_secs = 0;
    assert_rejected(client, &request, Code::InvalidRequest).await;

    request.timeout_secs = 120;
    request.resources.gpu.model = "H100".into();
    assert_rejected(client, &request, Code::InvalidRequest).await;

    request.resources.gpu.count = 1;
    request.resources.gpu.min_memory_bytes = u64::MAX;
    assert_rejected(client, &request, Code::NoCapacity).await;

    request.resources.gpu = GpuRequest::default();
    request.resources.memory_mb = 1 << 40;
    assert_rejected(client, &request, Code::NoCapacity).await;

    let page = sandboxes::list(client, None, 1)
        .await
        .expect("list sandboxes");
    assert!(page.items.is_empty());
});

// Only an exact retry can recover a workspace. The same requirements
// must also be checked against available hardware on a fresh submission.
local_test!(sandbox_gpu_requirements_control_placement_and_retries, {
    let _guard = RuntimeBackendOverrideGuard::install(vfio_gpu_worker());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = gpu_submission();
    let gpu = request.resources.gpu.clone();
    let unavailable = [
        GpuRequest {
            count: 2,
            ..gpu.clone()
        },
        GpuRequest {
            model: "A100".into(),
            ..gpu.clone()
        },
        GpuRequest {
            min_memory_bytes: 80 << 30,
            ..gpu.clone()
        },
        GpuRequest {
            min_compute_capability: "10.0".parse().expect("valid compute capability"),
            ..gpu.clone()
        },
    ];

    for requirement in &unavailable {
        request.resources.gpu = requirement.clone();
        assert_rejected(client, &request, Code::NoCapacity).await;
    }

    request.resources.gpu = gpu;
    let (created, _) = sandboxes::create(client, &request)
        .await
        .expect("reserve matching card");

    for requirement in unavailable {
        request.resources.gpu = requirement;
        assert_rejected(client, &request, Code::RequestConflict).await;
    }

    sandboxes::terminate(client, created.id)
        .await
        .expect("release matching card");
});

// A reservation belongs to the workspace even when no command is running.
local_test!(sandbox_holds_its_gpu_until_termination, {
    let _guard = RuntimeBackendOverrideGuard::install(vfio_gpu_worker());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let request = gpu_submission();
    let (created, _) = sandboxes::create(client, &request)
        .await
        .expect("reserve GPU");
    wait_ready(client, created.id).await;

    let current = sandboxes::inspect(client, created.id)
        .await
        .expect("inspect GPU reservation");
    assert_eq!(current.resources.gpu, request.resources.gpu);
    assert_eq!(current.gpu_device_ids, ["vfio:0000:03:00.0"]);
    assert_eq!(created.gpu_device_ids, current.gpu_device_ids);

    let page = sandboxes::list(client, None, 100)
        .await
        .expect("list reservations");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].gpu_device_ids, current.gpu_device_ids);

    let mut competitor = gpu_submission();
    competitor.resources.gpu = GpuRequest::count(1);
    assert_rejected(client, &competitor, Code::NoCapacity).await;

    sandboxes::terminate(client, created.id)
        .await
        .expect("terminate GPU sandbox");
    wait_removed(client, created.id).await;

    let (next, replayed) = sandboxes::create(client, &competitor)
        .await
        .expect("reserve released GPU");
    assert!(!replayed);
    assert_ne!(next.id, created.id);
    assert_eq!(next.gpu_device_ids, current.gpu_device_ids);

    sandboxes::terminate(client, next.id)
        .await
        .expect("release reused card");
});

/// The in-memory worker drains terminal input and returns only an exit status.
struct SilentCommand;

impl task_log_sink::Server for SilentCommand {
    /// Acknowledge completion so the worker can finish its output stream.
    async fn end(
        self: std::rc::Rc<Self>,
        _: task_log_sink::EndParams,
        _: task_log_sink::EndResults,
    ) -> Result<(), capnp::Error> {
        Ok(())
    }
}

// A stale replica must never authorize a command or stop while its worker is unreachable.
local_test!(sandbox_routes_to_the_worker_and_reports_partitions, {
    let _guard = RuntimeBackendOverrideGuard::install_factory(Arc::new(|| vfio_gpu_worker()));
    let nodes = TestNode::new_cluster_inproc(2)
        .await
        .expect("start sandbox cluster");
    let submitter = &nodes[0].node.clients.cluster.sandboxes;
    let (sandbox, _) = sandboxes::create(submitter, &gpu_submission())
        .await
        .expect("create sandbox");
    let (worker, peer) = if sandbox.node_id == nodes[0].id() {
        (&nodes[0], &nodes[1])
    } else {
        (&nodes[1], &nodes[0])
    };

    let client = &peer.node.clients.cluster.sandboxes;
    let visible = wait_until(
        Duration::from_secs(15),
        Duration::from_millis(100),
        || async {
            sandboxes::inspect(client, sandbox.id)
                .await
                .is_ok_and(|item| item.state == "ready")
        },
    )
    .await;
    assert!(
        visible,
        "sandbox never became visible through the other peer"
    );

    let terminal = sandboxes::exec(
        client,
        sandbox.id,
        &["/bin/sh".into()],
        ExecInput::Terminal {
            width: 80,
            height: 24,
        },
        capnp_rpc::new_client(SilentCommand),
    )
    .await
    .expect("open a terminal on the assigned worker");

    let invalid = mantissa_client::tasks::exec::resize(&terminal, 0, 40).await;
    assert!(invalid.is_err(), "accepted zero columns");
    mantissa_client::tasks::exec::resize(&terminal, 120, 40)
        .await
        .expect("invalid resize must leave the worker terminal usable");

    terminal
        .close_input_request()
        .send()
        .promise
        .await
        .expect("send EOF");
    let result = mantissa_client::tasks::wait_exec_result(&terminal)
        .await
        .expect("read worker result");
    assert_eq!(result.exit_code, Some(0));
    drop(terminal);

    let partition = peer.make_peer_control_plane_unreachable(worker).await;
    let error = sandboxes::terminate(client, sandbox.id)
        .await
        .expect_err("stop needs the owning worker");
    let failure = error
        .downcast_ref::<SandboxError>()
        .expect("typed stop failure");
    assert_eq!(failure.code, Code::WorkerUnavailable, "{failure}");

    peer.restore_peer_control_plane(worker, partition).await;
    let recovered = sandboxes::inspect(client, sandbox.id)
        .await
        .expect("inspect original assignment");
    assert_eq!(recovered.state, "ready");
    assert_eq!(recovered.node_id, worker.id());
    assert_eq!(recovered.gpu_device_ids, sandbox.gpu_device_ids);

    sandboxes::terminate(client, sandbox.id)
        .await
        .expect("route stop to worker");
});

// Expiry must reclaim the GPU even when the client has disconnected.
local_test!(sandbox_worker_enforces_the_original_deadline, {
    let _guard = RuntimeBackendOverrideGuard::install(vfio_gpu_worker());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = gpu_submission();
    request.timeout_secs = 2;

    let (sandbox, _) = sandboxes::create(client, &request)
        .await
        .expect("create temporary sandbox");
    wait_removed(client, sandbox.id).await;

    assert_rejected(client, &request, Code::Gone).await;

    let (next, _) = sandboxes::create(client, &gpu_submission())
        .await
        .expect("reuse expired GPU");
    assert_eq!(next.gpu_device_ids, sandbox.gpu_device_ids);

    sandboxes::terminate(client, next.id)
        .await
        .expect("release GPU");
});

/// Identify the only workspace on a dedicated test worker so recovery
/// cannot silently replace it or leave a second instance running.
async fn workspace_runtime(runtime: &InMemoryRuntimeBackend) -> String {
    let instances = runtime
        .list_instances(RuntimeListScope::Workloads)
        .await
        .expect("list running workloads");

    assert_eq!(instances.len(), 1);
    instances[0].id.clone()
}

// A restart must recover the retry key, workspace and exclusive GPU reservation.
local_test!(sandbox_retry_after_daemon_restart, {
    let directory = tempfile::tempdir().expect("worker directory");
    let db =
        Arc::new(Database::create(directory.path().join("state.redb")).expect("worker database"));
    let worker = Uuid::new_v4();
    let keys = HeadlessKeys::new(
        Arc::new(NoiseKeys::from_private_bytes([1; 32])),
        ed25519_dalek::SigningKey::from_bytes(&[2; 32]),
    );
    let runtime = vfio_gpu_worker();
    let config = HeadlessConfig {
        runtime_set: Some(RuntimeSet::singleton(
            IN_MEMORY_RUNTIME_BACKEND_KIND,
            runtime.clone(),
        )),
        local_volume_root: Some(directory.path().join("volumes")),
        ..HeadlessConfig::default()
    };

    let node = HeadlessNode::new_with(db.clone(), worker, keys.clone(), config.clone())
        .await
        .expect("start worker");
    let request = gpu_submission();
    let (created, _) = sandboxes::create(&node.clients.cluster.sandboxes, &request)
        .await
        .expect("create sandbox");
    wait_ready(&node.clients.cluster.sandboxes, created.id).await;
    let original = workspace_runtime(&runtime).await;
    node.shutdown().await.expect("shut down worker");

    let restarted = HeadlessNode::new_with(db, worker, keys, config)
        .await
        .expect("restart worker");
    let client = &restarted.clients.cluster.sandboxes;
    let (recovered, replayed) = sandboxes::create(client, &request)
        .await
        .expect("recover lost reply");

    assert!(replayed);
    assert_eq!(created.id, recovered.id);
    assert_eq!(created.expires_at, recovered.expires_at);
    assert_eq!(recovered.resources.gpu, request.resources.gpu);
    assert_eq!(recovered.gpu_device_ids, created.gpu_device_ids);
    wait_ready(client, recovered.id).await;
    assert_eq!(workspace_runtime(&runtime).await, original);

    assert_rejected(client, &gpu_submission(), Code::NoCapacity).await;

    sandboxes::terminate(client, recovered.id)
        .await
        .expect("terminate sandbox");
    wait_removed(client, recovered.id).await;
    restarted
        .shutdown()
        .await
        .expect("shut down restarted worker");
});

// A missing runtime has lost its files. Reusing the ID for a fresh workspace
// would let a later command act on different data without the caller knowing.
local_test!(sandbox_runtime_loss_ends_the_workspace, {
    let runtime = Arc::new(InMemoryRuntimeBackend::default());
    let _guard = RuntimeBackendOverrideGuard::install(runtime.clone());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let request = submission();
    let (sandbox, _) = sandboxes::create(client, &request)
        .await
        .expect("create sandbox");
    wait_ready(client, sandbox.id).await;

    let id = workspace_runtime(&runtime).await;
    runtime
        .remove_instance(&id, true, true)
        .await
        .expect("simulate loss of the runtime");

    wait_removed(client, sandbox.id).await;
    assert_rejected(client, &request, Code::Gone).await;
});
