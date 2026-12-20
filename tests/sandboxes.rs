#[macro_use]
mod common;

use common::convergence::wait_until;
use common::testkit::{RuntimeBackendOverrideGuard, TestNode};
use mantissa::runtime::set::RuntimeSet;
use mantissa::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, InMemoryRuntimeBackend};
use mantissa::runtime::types::{RuntimeBackend, RuntimeListScope};
use mantissa::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode};
use mantissa_client::resources::WorkloadResources;
use mantissa_client::sandboxes::{self, Code, CreateSandbox, SandboxError};
use mantissa_net::noise::NoiseKeys;
use mantissa_protocol::sandboxes_capnp::sandboxes::Client;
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

/// Check the protocol code independently of human-readable diagnostics.
fn assert_code(error: anyhow::Error, expected: Code) {
    let failure = error
        .downcast_ref::<SandboxError>()
        .expect("typed sandbox failure");
    assert_eq!(failure.code, expected, "{failure}");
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

    let page = sandboxes::list(client, None, 100)
        .await
        .expect("list sandboxes");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, sandbox.id);
    assert!(page.next.is_none());

    request.timeout_secs += 1;
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("changed request must conflict");
    assert_code(error, Code::RequestConflict);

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
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("removed sandbox must stay removed");
    assert_code(error, Code::Gone);
});

// Invalid submissions must leave the retry key free and expose no workspace.
local_test!(sandbox_validates_before_placement, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = submission();

    request.resources.memory_mb = u64::MAX;
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("memory must fit bytes");
    assert_code(error, Code::InvalidRequest);

    request.resources.memory_mb = 128;
    request.timeout_secs = 0;
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("timeout must be positive");
    assert_code(error, Code::InvalidRequest);

    request.timeout_secs = 120;
    request.resources.gpu.count = 1;
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("GPU access requires a device policy");
    assert_code(error, Code::InvalidRequest);

    request.resources.gpu.count = 0;
    request.resources.memory_mb = 1 << 40;
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("an oversized request cannot be queued");
    assert_code(error, Code::NoCapacity);

    let page = sandboxes::list(client, None, 1)
        .await
        .expect("list sandboxes");
    assert!(page.items.is_empty());
});

// A stale replica must never authorize a command or stop while its worker is unreachable.
local_test!(sandbox_routes_to_the_worker_and_reports_partitions, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let nodes = TestNode::new_cluster_inproc(2)
        .await
        .expect("start sandbox cluster");
    let submitter = &nodes[0].node.clients.cluster.sandboxes;
    let (sandbox, _) = sandboxes::create(submitter, &submission())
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

    let partition = peer.make_peer_control_plane_unreachable(worker).await;
    let error = sandboxes::terminate(client, sandbox.id)
        .await
        .expect_err("stop needs the owning worker");
    assert_code(error, Code::WorkerUnavailable);

    peer.restore_peer_control_plane(worker, partition).await;
    let recovered = sandboxes::inspect(client, sandbox.id)
        .await
        .expect("inspect original assignment");
    assert_eq!(recovered.state, "ready");
    assert_eq!(recovered.node_id, worker.id());

    sandboxes::terminate(client, sandbox.id)
        .await
        .expect("route stop to worker");
});

// Expiry must reclaim the workspace even when the client has disconnected.
local_test!(sandbox_worker_enforces_the_original_deadline, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.sandboxes;
    let mut request = submission();
    request.timeout_secs = 2;

    let (sandbox, _) = sandboxes::create(client, &request)
        .await
        .expect("create temporary sandbox");
    wait_removed(client, sandbox.id).await;

    let error = sandboxes::create(client, &request)
        .await
        .expect_err("expiry must survive create retries");
    assert_code(error, Code::Gone);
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

// The submitting daemon must recover its retry key and adopt the original
// workspace even when a client lost the first create reply.
local_test!(sandbox_retry_after_daemon_restart, {
    let directory = tempfile::tempdir().expect("worker directory");
    let db =
        Arc::new(Database::create(directory.path().join("state.redb")).expect("worker database"));
    let worker = Uuid::new_v4();
    let keys = HeadlessKeys::new(
        Arc::new(NoiseKeys::from_private_bytes([1; 32])),
        ed25519_dalek::SigningKey::from_bytes(&[2; 32]),
    );
    let runtime = Arc::new(InMemoryRuntimeBackend::default());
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
    let request = submission();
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
    wait_ready(client, recovered.id).await;
    assert_eq!(workspace_runtime(&runtime).await, original);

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
    let error = sandboxes::create(client, &request)
        .await
        .expect_err("a retry cannot replace a lost workspace");
    assert_code(error, Code::Gone);
});
