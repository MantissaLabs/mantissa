#[macro_use]
mod common;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use common::convergence::wait_until;
use common::testkit::{
    ClusterConfig, InMemoryRuntimeBackend, RuntimeBackendOverrideGuard, TestNode,
};
use mantissa::runtime::set::RuntimeSet;
use mantissa::runtime::testing::IN_MEMORY_RUNTIME_BACKEND_KIND;
use mantissa::runtime::types::{
    RuntimeAttachmentTarget, RuntimeBackend, RuntimeCapabilities, RuntimeCreateRequest,
    RuntimeError, RuntimeEvents, RuntimeInfo, RuntimeListScope, RuntimeNetworkConfig,
    RuntimeResult, RuntimeSandboxNetworkMode, RuntimeSandboxPolicy,
};
use mantissa::server::headless::{HeadlessConfig, HeadlessKeys, HeadlessNode, HeadlessTransport};
use mantissa::task::types::{TaskStateFilter, TaskValue};
use mantissa::workload::model::{ExecutionPlatform, IsolationMode, WorkloadAdmissionState};
use mantissa::workload::model::{WorkloadPhase, WorkloadSpec, WorkloadStateFilter};
use mantissa::workload::types::{WorkloadAdmissionMode, WorkloadDeploymentPolicy};
use mantissa_net::noise::NoiseKeys;
use mantissa_protocol::jobs::{JobStatus as ProtoJobStatus, job_submit_spec, jobs};
use mantissa_store::uuid_key::UuidKey;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tempfile::tempdir;
use tokio::sync::Mutex as AsyncMutex;
use tokio::time::sleep;
use uuid::Uuid;

const OVERCOMMITTED_CPU_MILLIS: u64 = 500_000;
const OVERCOMMITTED_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

local_test!(jobs_submit_and_reach_succeeded_after_task_exit, {
    let backend = Arc::new(ControllableExitRuntimeBackend::default());
    let _guard = RuntimeBackendOverrideGuard::install(backend.clone());
    let node = TestNode::new().await;

    let job_id = submit_job(&node.node.clients.cluster.jobs, "demo-job", 0, 0)
        .await
        .expect("submit job");
    let inspected = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect submitted job");
    assert_eq!(inspected.snapshot.id, job_id);

    let active_workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch one workload");
    let inspected = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect running job");
    assert!(
        inspected.attempts.iter().any(|attempt| {
            attempt.workload_id == active_workload_id && attempt.is_active && attempt.is_last
        }),
        "inspect should expose the active workload attempt through the jobs surface"
    );

    backend
        .signal_workload_exit(active_workload_id, 0)
        .await
        .expect("emit successful runtime exit");

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Succeeded,
            Duration::from_secs(10)
        )
        .await,
        "job should converge to succeeded after task exit"
    );
});

local_test!(jobs_retry_after_failed_task, {
    let backend = Arc::new(ControllableExitRuntimeBackend::default());
    let _guard = RuntimeBackendOverrideGuard::install(backend.clone());
    let node = TestNode::new().await;

    let job_id = submit_job(&node.node.clients.cluster.jobs, "retry-job", 1, 0)
        .await
        .expect("submit retrying job");

    let first_workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch first workload");

    backend
        .signal_workload_exit(first_workload_id, 1)
        .await
        .expect("emit failed runtime exit");

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.jobs.clone();
            async move {
                let jobs = list_jobs(&client).await.expect("list jobs");
                jobs.iter().any(|job| {
                    job.id == job_id
                        && job.status == ProtoJobStatus::Running
                        && job.attempts_started >= 2
                        && job
                            .active_workload_id
                            .is_some_and(|workload_id| workload_id != first_workload_id)
                })
            }
        })
        .await,
        "job should launch a second attempt after the first workload exits unsuccessfully"
    );

    let tasks = node
        .node
        .controllers
        .workloads
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list tasks");
    assert!(
        tasks.iter().any(|task| task.id == first_workload_id),
        "first failed workload should remain visible in the replicated workload store"
    );
});

local_test!(jobs_gang_admission_records_grouped_attempt, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let job_id = submit_job_with_admission(
        &node.node.clients.cluster.jobs,
        "gang-job",
        WorkloadAdmissionMode::Gang,
    )
    .await
    .expect("submit gang-admitted job");

    let workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("gang job should launch one workload");

    let workload = node
        .node
        .controllers
        .workloads
        .inspect_workload(workload_id)
        .await
        .expect("inspect gang job workload");
    assert!(
        workload.admission_group_id.is_some(),
        "gang job attempt should record an admission group id"
    );
    assert_eq!(
        workload.admission_state,
        WorkloadAdmissionState::GroupCommitted,
        "gang job attempt should become runnable only after group commit"
    );
});

local_test!(jobs_gang_capacity_failure_leaves_no_attempt_workloads, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let job_id = submit_job_with_admission_resources(
        &node.node.clients.cluster.jobs,
        "gang-job-overcommit",
        WorkloadAdmissionMode::Gang,
        OVERCOMMITTED_CPU_MILLIS,
        OVERCOMMITTED_MEMORY_BYTES,
    )
    .await
    .expect("submit overcommitted gang-admitted job");

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Failed,
            Duration::from_secs(10),
        )
        .await,
        "overcommitted gang job should fail the launch attempt"
    );

    let inspected = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect failed gang job");
    assert_eq!(inspected.snapshot.attempts_started, 1);
    let detail = inspected
        .snapshot
        .status_detail
        .as_deref()
        .expect("failed gang job should report a launch detail");
    assert!(
        detail.contains("not enough schedulable slots or resources"),
        "failed gang job should explain the reservation failure: {detail}"
    );
    assert!(
        inspected.snapshot.active_workload_id.is_none(),
        "failed gang job should not keep an active workload id"
    );
    assert!(
        inspected.attempts.is_empty(),
        "failed gang admission should not leave job attempt workload rows"
    );

    let workloads = node
        .node
        .controllers
        .workloads
        .list_workloads(&TaskStateFilter::all())
        .await
        .expect("list workloads after failed gang job");
    assert!(
        workloads
            .iter()
            .filter_map(|workload| workload.job_owner())
            .all(|owner| owner.job_id != job_id),
        "failed gang admission should not leak job-owned workload rows"
    );
});

local_test!(jobs_cancel_running_job_reaches_cancelled, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let job_id = submit_job(&node.node.clients.cluster.jobs, "cancel-job", 0, 0)
        .await
        .expect("submit cancellable job");

    let active_workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch one workload before cancellation");

    let snapshot = cancel_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("cancel job");
    assert_eq!(snapshot.id, job_id);
    assert!(
        matches!(
            snapshot.status,
            ProtoJobStatus::Cancelling | ProtoJobStatus::Cancelled
        ),
        "cancel should move the job into cancelling or cancelled state"
    );
    assert_eq!(snapshot.active_workload_id, Some(active_workload_id));

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Cancelled,
            Duration::from_secs(10)
        )
        .await,
        "job should converge to cancelled after the active workload is stopped"
    );
});

local_test!(jobs_delete_requires_terminal_state_and_removes_job, {
    let backend = Arc::new(ControllableExitRuntimeBackend::default());
    let _guard = RuntimeBackendOverrideGuard::install(backend.clone());
    let node = TestNode::new().await;

    let job_id = submit_job(&node.node.clients.cluster.jobs, "delete-job", 0, 0)
        .await
        .expect("submit deletable job");

    let delete_error = delete_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect_err("non-terminal delete should fail");
    assert!(
        delete_error.to_string().contains("not terminal"),
        "delete error should explain that the job must be terminal first"
    );

    let active_workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch one workload");

    backend
        .signal_workload_exit(active_workload_id, 0)
        .await
        .expect("emit successful runtime exit");

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Succeeded,
            Duration::from_secs(10)
        )
        .await,
        "job should converge to succeeded before delete"
    );

    let removed = delete_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("delete terminal job");
    assert_eq!(removed.id, job_id);
    assert_eq!(removed.status, ProtoJobStatus::Succeeded);

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.jobs.clone();
            async move {
                let jobs = list_jobs(&client).await.expect("list jobs");
                jobs.into_iter().all(|job| job.id != job_id)
            }
        })
        .await,
        "deleted job should disappear from the replicated jobs surface"
    );
});

local_test!(jobs_runtime_selection_reaches_workload_attempts, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let policy = RuntimeSandboxPolicy {
        network: RuntimeSandboxNetworkMode::Blocked,
        ..Default::default()
    };

    let job_id = submit_job_with_spec(
        &node.node.clients.cluster.jobs,
        "sandboxed-job",
        0,
        0,
        |spec| {
            spec.set_isolation_mode("sandboxed");
            spec.set_isolation_profile("oci-default");
            let mut execution = spec.reborrow().get_execution().expect("job execution");
            mantissa_sandbox_policy::wire::write_policy(
                &policy,
                execution
                    .reborrow()
                    .init_execution_metadata()
                    .init_sandbox_policy(),
            );
        },
    )
    .await
    .expect("submit sandboxed job");

    let inspected = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect submitted sandboxed job");
    assert_eq!(inspected.snapshot.execution_platform, "oci");
    assert_eq!(inspected.snapshot.isolation_mode, "sandboxed");
    assert_eq!(
        inspected.snapshot.isolation_profile.as_deref(),
        Some("oci-default")
    );

    let active_workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch one sandboxed workload");
    let workload = node
        .node
        .controllers
        .workloads
        .inspect_workload(active_workload_id)
        .await
        .expect("inspect sandboxed job workload");
    assert_eq!(workload.execution_platform, ExecutionPlatform::Oci);
    assert_eq!(workload.isolation_mode, IsolationMode::Sandboxed);
    assert_eq!(workload.isolation_profile.as_deref(), Some("oci-default"));
    assert_eq!(workload.sandbox_policy.as_ref(), Some(&policy));

    let inspected = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect launched sandboxed job");
    assert!(
        inspected.attempts.iter().any(|attempt| {
            attempt.workload_id == active_workload_id
                && attempt.execution_platform == "oci"
                && attempt.isolation_mode == "sandboxed"
                && attempt.isolation_profile.as_deref() == Some("oci-default")
        }),
        "derived attempt summaries should expose the requested runtime selection"
    );
});

local_test!(jobs_reject_invalid_isolation_before_admission, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let controllers = &node.node.controllers;
    let scheduler = controllers
        .scheduler
        .snapshot()
        .await
        .expect("read scheduler");
    let cases = [
        (
            "unknown platform",
            "unknown",
            "standard",
            false,
            "invalid execution platform",
        ),
        (
            "unknown isolation",
            "oci",
            "unknown",
            false,
            "invalid isolation mode",
        ),
        (
            "missing policy",
            "oci",
            "sandboxed",
            false,
            "requires a sandbox policy",
        ),
        (
            "unexpected policy",
            "oci",
            "standard",
            true,
            "requires sandboxed isolation",
        ),
    ];

    for (name, platform, isolation, has_policy, expected_error) in cases {
        let error = submit_job_with_spec(&node.node.clients.cluster.jobs, name, 0, 0, |spec| {
            spec.set_execution_platform(platform);
            spec.set_isolation_mode(isolation);

            if has_policy {
                let execution = spec.reborrow().get_execution().expect("job execution");
                mantissa_sandbox_policy::wire::write_policy(
                    &RuntimeSandboxPolicy::default(),
                    execution.init_execution_metadata().init_sandbox_policy(),
                );
            }
        })
        .await
        .expect_err("invalid RPC must be rejected");

        assert!(
            error.to_string().contains(expected_error),
            "{name}: {error}"
        );
    }

    assert!(controllers.jobs.list_jobs().expect("jobs").is_empty());
    assert!(
        controllers
            .workloads
            .list_workloads(&WorkloadStateFilter::all())
            .await
            .expect("workloads")
            .is_empty()
    );
    assert_eq!(
        controllers
            .scheduler
            .snapshot()
            .await
            .expect("read scheduler"),
        scheduler
    );
});

local_test!(jobs_progress_deadline_fails_attempt_waiting_for_network, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let missing_network_id = Uuid::new_v4();
    let job_id = submit_job_with_deployment_policy(
        &node.node.clients.cluster.jobs,
        "network-deadline-job",
        0,
        0,
        WorkloadDeploymentPolicy {
            progress_deadline_secs: 1,
            healthy_deadline_secs: 600,
            min_healthy_secs: 1,
        },
        &[missing_network_id],
    )
    .await
    .expect("submit job blocked on a missing network");

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Failed,
            Duration::from_secs(10)
        )
        .await,
        "job should fail once the deployment progress deadline expires"
    );
    let detail = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect failed job")
        .snapshot
        .status_detail
        .expect("failed job should carry status detail");
    assert!(
        detail.contains("deployment progress deadline"),
        "job failure should explain the progress deadline: {detail}"
    );
});

local_test!(jobs_healthy_deadline_fails_bootstrapping_attempt, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let job_id = submit_job_with_deployment_policy(
        &node.node.clients.cluster.jobs,
        "healthy-deadline-job",
        0,
        0,
        WorkloadDeploymentPolicy {
            progress_deadline_secs: 600,
            healthy_deadline_secs: 1,
            min_healthy_secs: 1,
        },
        &[],
    )
    .await
    .expect("submit job with short healthy deadline");
    let workload_id = wait_for_active_workload(
        &node.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(5),
    )
    .await
    .expect("job should launch one workload");

    mark_workload_phase_with_created_at(
        &node,
        workload_id,
        WorkloadPhase::Pulling,
        Utc::now() - ChronoDuration::seconds(2),
    )
    .await;

    assert!(
        wait_for_job_status(
            &node.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Failed,
            Duration::from_secs(10)
        )
        .await,
        "job should fail once the launched workload exceeds its healthy deadline"
    );
    let detail = inspect_job(&node.node.clients.cluster.jobs, job_id)
        .await
        .expect("inspect failed job")
        .snapshot
        .status_detail
        .expect("failed job should carry status detail");
    assert!(
        detail.contains("healthy deadline"),
        "job failure should explain the healthy deadline: {detail}"
    );
});

local_test!(jobs_retry_backoff_survives_controller_restart, {
    let state_dir = tempdir().expect("state dir");
    let db_path = state_dir.path().join("state.redb");
    let db = Arc::new(mantissa_store::database::Database::create(db_path).expect("create redb"));
    let self_id = Uuid::new_v4();
    let noise_keys = Arc::new(NoiseKeys::from_private_bytes([0x21; 32]));
    let signing = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let local_volume_root = state_dir.path().join("volumes");
    let runtime = Arc::new(ControllableExitRuntimeBackend::default());

    let node = create_restartable_job_node(
        db.clone(),
        self_id,
        HeadlessKeys::new(noise_keys.clone(), signing.clone()),
        runtime.clone(),
        local_volume_root.clone(),
    )
    .await;

    let job_id = submit_job(&node.clients.cluster.jobs, "restartable-job", 1, 3)
        .await
        .expect("submit restartable job");

    let first_workload_id =
        wait_for_active_workload(&node.clients.cluster.jobs, job_id, Duration::from_secs(5))
            .await
            .expect("job should launch first workload before restart");
    runtime
        .signal_workload_exit(first_workload_id, 1)
        .await
        .expect("emit failed runtime exit");

    assert!(
        wait_for_job_status(
            &node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Retrying,
            Duration::from_secs(10)
        )
        .await,
        "job should enter retrying before restart"
    );

    node.shutdown().await.expect("shut down restartable node");

    let restarted = create_restartable_job_node(
        db,
        self_id,
        HeadlessKeys::new(noise_keys, signing),
        runtime.clone(),
        local_volume_root,
    )
    .await;

    assert!(
        !wait_until(Duration::from_secs(1), Duration::from_millis(100), || {
            let client = restarted.clients.cluster.jobs.clone();
            async move {
                let jobs = list_jobs(&client).await.expect("list jobs after restart");
                jobs.iter().any(|job| {
                    job.id == job_id
                        && job.attempts_started >= 2
                        && job
                            .active_workload_id
                            .is_some_and(|workload_id| workload_id != first_workload_id)
                })
            }
        })
        .await,
        "job should not launch the retry immediately after restart while backoff is still active"
    );

    let second_workload_id = wait_for_active_workload_transition(
        &restarted.clients.cluster.jobs,
        job_id,
        Some(first_workload_id),
        Duration::from_secs(10),
    )
    .await
    .expect("job should launch retry attempt after persisted backoff");

    runtime
        .signal_workload_exit(second_workload_id, 0)
        .await
        .expect("emit successful runtime exit after restart");

    assert!(
        wait_for_job_status(
            &restarted.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Succeeded,
            Duration::from_secs(10)
        )
        .await,
        "restarted controller should complete the retried job successfully"
    );
});

local_test!(jobs_retrying_owner_failover_launches_next_attempt, {
    let backends: Vec<Arc<ControllableExitRuntimeBackend>> = (0..3)
        .map(|_| Arc::new(ControllableExitRuntimeBackend::default()))
        .collect();
    let next_backend = Arc::new(AtomicUsize::new(0));
    let backend_sequence = backends.clone();
    let _guard = RuntimeBackendOverrideGuard::install_factory(Arc::new(move || {
        let index = next_backend.fetch_add(1, Ordering::Relaxed);
        let backend: Arc<dyn RuntimeBackend + Send + Sync> = backend_sequence
            .get(index)
            .expect("runtime backend for cluster node")
            .clone();
        backend
    }));
    let mut cluster = TestNode::new_cluster_inproc_with_config(
        3,
        ClusterConfig {
            sync_tick_ms: Some(100),
            gossip_tick_ms: Some(100),
            ..ClusterConfig::default()
        },
    )
    .await
    .expect("create jobs failover cluster");
    TestNode::wait_cluster_ready_all(&cluster, 3, Duration::from_secs(10))
        .await
        .expect("jobs failover cluster should converge to three ready nodes");
    let backend_by_node = cluster
        .iter()
        .zip(backends.iter())
        .map(|(node, backend)| (node.id(), backend.clone()))
        .collect::<HashMap<_, _>>();

    let job_id = submit_job(&cluster[0].node.clients.cluster.jobs, "failover-job", 1, 2)
        .await
        .expect("submit failover job");
    let owner_id = select_job_owner_for_test(job_id, &cluster_ids(&cluster)).expect("job owner");
    let owner_index = cluster
        .iter()
        .position(|node| node.id() == owner_id)
        .expect("owner index");
    let owner = &cluster[owner_index];

    let first_workload_id = wait_for_active_workload(
        &owner.node.clients.cluster.jobs,
        job_id,
        Duration::from_secs(10),
    )
    .await
    .expect("job should launch first workload");
    let first_attempt = owner
        .node
        .controllers
        .workloads
        .inspect_workload(first_workload_id)
        .await
        .expect("inspect first workload");
    let first_backend = backend_for_node(&backend_by_node, first_attempt.node_id);
    first_backend
        .signal_workload_exit(first_workload_id, 1)
        .await
        .expect("emit failed first workload exit");

    assert!(
        wait_for_job_status(
            &owner.node.clients.cluster.jobs,
            job_id,
            ProtoJobStatus::Retrying,
            Duration::from_secs(10)
        )
        .await,
        "job should enter retrying before owner failover"
    );

    cluster[owner_index].leave().await.expect("owner leave");
    let departed_owner = cluster.remove(owner_index);
    let departed_owner_node = departed_owner.node;
    departed_owner_node
        .shutdown()
        .await
        .expect("shut down departed job owner");

    for node in &cluster {
        node.assert_cluster_size(2, "remaining nodes should converge after owner leave")
            .await;
    }

    let remaining_ids = cluster_ids(&cluster);
    let remaining_owner_id =
        select_job_owner_for_test(job_id, &remaining_ids).expect("post-failover job owner");
    let remaining_owner = cluster
        .iter()
        .find(|node| node.id() == remaining_owner_id)
        .expect("post-failover owner node");

    let second_workload_id = wait_for_active_workload_transition(
        &remaining_owner.node.clients.cluster.jobs,
        job_id,
        Some(first_workload_id),
        Duration::from_secs(12),
    )
    .await
    .expect("remaining owner should launch retry attempt after failover");

    let second_attempt = remaining_owner
        .node
        .controllers
        .workloads
        .inspect_workload(second_workload_id)
        .await
        .expect("inspect second workload");
    assert_ne!(
        second_attempt.node_id, owner_id,
        "retry attempt should not be placed on the departed owner"
    );
    let second_backend = backend_for_node(&backend_by_node, second_attempt.node_id);
    second_backend
        .signal_workload_exit(second_workload_id, 0)
        .await
        .expect("emit successful retry exit after failover");

    if !wait_for_job_status(
        &remaining_owner.node.clients.cluster.jobs,
        job_id,
        ProtoJobStatus::Succeeded,
        Duration::from_secs(20),
    )
    .await
    {
        panic!(
            "post-failover owner should complete the job after the retry attempt exits: {}; backend exits: {}",
            describe_remaining_job_state(&cluster, job_id, second_workload_id).await,
            describe_backend_exit_events(&backend_by_node).await
        );
    }

    for node in &cluster {
        assert!(
            wait_for_job_status(
                &node.node.clients.cluster.jobs,
                job_id,
                ProtoJobStatus::Succeeded,
                Duration::from_secs(10)
            )
            .await,
            "remaining node should observe the completed job after owner failover"
        );
    }
});

#[derive(Clone, Debug)]
struct JobSnapshot {
    id: Uuid,
    status: ProtoJobStatus,
    status_detail: Option<String>,
    attempts_started: u32,
    active_workload_id: Option<Uuid>,
    execution_platform: String,
    isolation_mode: String,
    isolation_profile: Option<String>,
}

#[derive(Clone, Debug)]
struct JobAttemptSnapshot {
    workload_id: Uuid,
    is_active: bool,
    is_last: bool,
    execution_platform: String,
    isolation_mode: String,
    isolation_profile: Option<String>,
}

#[derive(Clone, Debug)]
struct JobDetail {
    snapshot: JobSnapshot,
    attempts: Vec<JobAttemptSnapshot>,
}

/// Submits one first-class job through the jobs capability and returns the generated id.
async fn submit_job(
    client: &jobs::Client,
    name: &str,
    max_retries: u32,
    retry_backoff_secs: u32,
) -> Result<Uuid, capnp::Error> {
    submit_job_with_spec(client, name, max_retries, retry_backoff_secs, |_| {}).await
}

/// Submits one first-class job with explicit deployment deadlines and execution networks.
async fn submit_job_with_deployment_policy(
    client: &jobs::Client,
    name: &str,
    max_retries: u32,
    retry_backoff_secs: u32,
    deployment_policy: WorkloadDeploymentPolicy,
    execution_networks: &[Uuid],
) -> Result<Uuid, capnp::Error> {
    let mut request = client.submit_request();
    {
        let mut builder = request.get().init_spec();
        builder.set_name(name);
        builder.set_execution_platform("oci");
        builder.set_isolation_mode("standard");
        builder.set_isolation_profile("");
        let mut execution = builder.reborrow().init_execution();
        execution.set_image("ghcr.io/mantissa/demo-job:latest");
        execution.set_tty(false);
        execution.set_cpu_millis(250);
        execution.set_memory_bytes(128 * 1024 * 1024);
        execution.set_gpu_count(0);
        execution.reborrow().init_command(0);
        execution.reborrow().init_env(0);
        execution.reborrow().init_secret_files(0);
        execution.reborrow().init_volumes(0);
        let mut networks = execution
            .reborrow()
            .init_networks(execution_networks.len() as u32);
        for (index, network_id) in execution_networks.iter().enumerate() {
            networks.set(index as u32, network_id.as_bytes());
        }
        let mut retry_policy = builder.reborrow().init_retry_policy();
        retry_policy.set_max_retries(max_retries);
        retry_policy.set_backoff_secs(retry_backoff_secs);
        let mut policy = builder.reborrow().init_deployment_policy();
        policy.set_progress_deadline_secs(deployment_policy.progress_deadline_secs);
        policy.set_healthy_deadline_secs(deployment_policy.healthy_deadline_secs);
        policy.set_min_healthy_secs(deployment_policy.min_healthy_secs);
    }
    let response = request.send().promise.await?;
    read_uuid(response.get()?.get_job_id()?)
}

/// Submits one first-class job with an explicit workload admission mode.
async fn submit_job_with_admission(
    client: &jobs::Client,
    name: &str,
    admission_mode: WorkloadAdmissionMode,
) -> Result<Uuid, capnp::Error> {
    submit_job_with_admission_resources(client, name, admission_mode, 250, 128 * 1024 * 1024).await
}

/// Submits one first-class job with explicit admission and resource requirements.
async fn submit_job_with_admission_resources(
    client: &jobs::Client,
    name: &str,
    admission_mode: WorkloadAdmissionMode,
    cpu_millis: u64,
    memory_bytes: u64,
) -> Result<Uuid, capnp::Error> {
    let mut request = client.submit_request();
    {
        let mut builder = request.get().init_spec();
        builder.set_name(name);
        builder.set_execution_platform("oci");
        builder.set_isolation_mode("standard");
        builder.set_isolation_profile("");
        let mut execution = builder.reborrow().init_execution();
        execution.set_image("ghcr.io/mantissa/demo-job:latest");
        execution.set_tty(false);
        execution.set_cpu_millis(cpu_millis);
        execution.set_memory_bytes(memory_bytes);
        execution.set_gpu_count(0);
        execution.reborrow().init_command(0);
        execution.reborrow().init_env(0);
        execution.reborrow().init_secret_files(0);
        execution.reborrow().init_volumes(0);
        execution.reborrow().init_networks(0);
        let mut retry_policy = builder.reborrow().init_retry_policy();
        retry_policy.set_max_retries(0);
        retry_policy.set_backoff_secs(0);
        let proto_mode = match admission_mode {
            WorkloadAdmissionMode::Incremental => {
                mantissa_protocol::workload::AdmissionMode::Incremental
            }
            WorkloadAdmissionMode::Gang => mantissa_protocol::workload::AdmissionMode::Gang,
        };
        builder
            .reborrow()
            .init_admission_policy()
            .set_mode(proto_mode);
    }
    let response = request.send().promise.await?;
    read_uuid(response.get()?.get_job_id()?)
}

/// Prepares a valid job RPC, then lets caller tests adjust the fields they exercise.
async fn submit_job_with_spec(
    client: &jobs::Client,
    name: &str,
    max_retries: u32,
    retry_backoff_secs: u32,
    configure: impl FnOnce(&mut job_submit_spec::Builder<'_>),
) -> Result<Uuid, capnp::Error> {
    let mut request = client.submit_request();
    {
        let mut builder = request.get().init_spec();
        builder.set_name(name);
        builder.set_execution_platform("oci");
        builder.set_isolation_mode("standard");
        let mut execution = builder.reborrow().init_execution();
        execution.set_image("ghcr.io/mantissa/demo-job:latest");
        execution.set_tty(false);
        execution.set_cpu_millis(250);
        execution.set_memory_bytes(128 * 1024 * 1024);
        execution.set_gpu_count(0);
        execution.reborrow().init_command(0);
        execution.reborrow().init_env(0);
        execution.reborrow().init_secret_files(0);
        execution.reborrow().init_volumes(0);
        execution.reborrow().init_networks(0);
        let mut retry_policy = builder.reborrow().init_retry_policy();
        retry_policy.set_max_retries(max_retries);
        retry_policy.set_backoff_secs(retry_backoff_secs);

        configure(&mut builder);
    }
    let response = request.send().promise.await?;
    read_uuid(response.get()?.get_job_id()?)
}

/// Lists the current replicated jobs exposed by the jobs capability.
async fn list_jobs(client: &jobs::Client) -> Result<Vec<JobSnapshot>, capnp::Error> {
    let response = client.list_request().send().promise.await?;
    let jobs = response.get()?.get_jobs()?;
    let mut snapshots = Vec::with_capacity(jobs.len() as usize);
    for reader in jobs.iter() {
        snapshots.push(JobSnapshot {
            id: read_uuid(reader.get_id()?)?,
            status: reader.get_status()?,
            status_detail: read_optional_text(reader.get_status_detail()?.to_str()?),
            attempts_started: reader.get_attempts_started(),
            active_workload_id: read_optional_uuid(reader.get_active_workload_id()?),
            execution_platform: reader.get_execution_platform()?.to_str()?.to_string(),
            isolation_mode: reader.get_isolation_mode()?.to_str()?.to_string(),
            isolation_profile: read_optional_text(reader.get_isolation_profile()?.to_str()?),
        });
    }
    Ok(snapshots)
}

/// Loads one replicated job snapshot by its durable identifier.
async fn inspect_job(client: &jobs::Client, job_id: Uuid) -> Result<JobDetail, capnp::Error> {
    let mut request = client.inspect_request();
    request.get().set_id(job_id.as_bytes());
    let response = request.send().promise.await?;
    let reader = response.get()?.get_job()?;
    let snapshot = reader.get_snapshot()?;
    let mut attempts = Vec::new();
    for attempt in reader.get_attempts()?.iter() {
        attempts.push(JobAttemptSnapshot {
            workload_id: read_uuid(attempt.get_workload_id()?)?,
            is_active: attempt.get_is_active(),
            is_last: attempt.get_is_last(),
            execution_platform: attempt.get_execution_platform()?.to_str()?.to_string(),
            isolation_mode: attempt.get_isolation_mode()?.to_str()?.to_string(),
            isolation_profile: read_optional_text(attempt.get_isolation_profile()?.to_str()?),
        });
    }
    Ok(JobDetail {
        snapshot: JobSnapshot {
            id: read_uuid(snapshot.get_id()?)?,
            status: snapshot.get_status()?,
            status_detail: read_optional_text(snapshot.get_status_detail()?.to_str()?),
            attempts_started: snapshot.get_attempts_started(),
            active_workload_id: read_optional_uuid(snapshot.get_active_workload_id()?),
            execution_platform: snapshot.get_execution_platform()?.to_str()?.to_string(),
            isolation_mode: snapshot.get_isolation_mode()?.to_str()?.to_string(),
            isolation_profile: read_optional_text(snapshot.get_isolation_profile()?.to_str()?),
        },
        attempts,
    })
}

/// Requests cancellation for one job through the jobs capability.
async fn cancel_job(client: &jobs::Client, job_id: Uuid) -> Result<JobSnapshot, capnp::Error> {
    let mut request = client.cancel_request();
    request.get().set_id(job_id.as_bytes());
    let response = request.send().promise.await?;
    let reader = response.get()?.get_job()?;
    Ok(JobSnapshot {
        id: read_uuid(reader.get_id()?)?,
        status: reader.get_status()?,
        status_detail: read_optional_text(reader.get_status_detail()?.to_str()?),
        attempts_started: reader.get_attempts_started(),
        active_workload_id: read_optional_uuid(reader.get_active_workload_id()?),
        execution_platform: reader.get_execution_platform()?.to_str()?.to_string(),
        isolation_mode: reader.get_isolation_mode()?.to_str()?.to_string(),
        isolation_profile: read_optional_text(reader.get_isolation_profile()?.to_str()?),
    })
}

/// Deletes one terminal job through the jobs capability.
async fn delete_job(client: &jobs::Client, job_id: Uuid) -> Result<JobSnapshot, capnp::Error> {
    let mut request = client.delete_request();
    request.get().set_id(job_id.as_bytes());
    let response = request.send().promise.await?;
    let reader = response.get()?.get_job()?;
    Ok(JobSnapshot {
        id: read_uuid(reader.get_id()?)?,
        status: reader.get_status()?,
        status_detail: read_optional_text(reader.get_status_detail()?.to_str()?),
        attempts_started: reader.get_attempts_started(),
        active_workload_id: read_optional_uuid(reader.get_active_workload_id()?),
        execution_platform: reader.get_execution_platform()?.to_str()?.to_string(),
        isolation_mode: reader.get_isolation_mode()?.to_str()?.to_string(),
        isolation_profile: read_optional_text(reader.get_isolation_profile()?.to_str()?),
    })
}

/// Waits until the selected job exposes one active workload identifier.
async fn wait_for_active_workload(
    client: &jobs::Client,
    job_id: Uuid,
    timeout: Duration,
) -> Option<Uuid> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let jobs = list_jobs(client).await.expect("list jobs");
        if let Some(workload_id) = jobs
            .into_iter()
            .find(|job| job.id == job_id)
            .and_then(|job| job.active_workload_id)
        {
            return Some(workload_id);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until the selected job reaches the expected coarse lifecycle status.
async fn wait_for_job_status(
    client: &jobs::Client,
    job_id: Uuid,
    expected: ProtoJobStatus,
    timeout: Duration,
) -> bool {
    wait_until(timeout, Duration::from_millis(100), || {
        let client = client.clone();
        async move {
            let jobs = list_jobs(&client).await.expect("list jobs");
            jobs.into_iter()
                .any(|job| job.id == job_id && job.status == expected)
        }
    })
    .await
}

/// Forces one persisted job workload into a selected phase with an old creation timestamp.
async fn mark_workload_phase_with_created_at(
    node: &TestNode,
    workload_id: Uuid,
    phase: WorkloadPhase,
    created_at: chrono::DateTime<Utc>,
) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut task = loop {
        match node
            .node
            .controllers
            .workloads
            .inspect_workload(workload_id)
            .await
        {
            Ok(task) => break task,
            Err(error) if tokio::time::Instant::now() < deadline => {
                let _ = error;
                sleep(Duration::from_millis(50)).await;
            }
            Err(error) => panic!("inspect job workload {workload_id}: {error:#}"),
        }
    };
    task.state = phase;
    task.created_at = created_at.to_rfc3339();
    task.updated_at = Utc::now().to_rfc3339();
    node.node
        .stores
        .workloads
        .upsert(
            &UuidKey::from(workload_id),
            task_spec_to_value(&task).into(),
        )
        .await
        .expect("persist job workload state");
}

/// Rebuilds one workload-store value from a workload spec for state injection tests.
fn task_spec_to_value(spec: &WorkloadSpec) -> TaskValue {
    TaskValue {
        resolved_execution: spec.resolved_execution.clone(),
        sandbox_policy: spec.sandbox_policy.clone(),
        execution_assignment: spec.execution_assignment.clone(),
        id: spec.id,
        name: spec.name.clone(),
        image: spec.image.clone(),
        execution_platform: spec.execution_platform,
        isolation_mode: spec.isolation_mode,
        isolation_profile: spec.isolation_profile.clone(),
        state: spec.state.clone(),
        phase_reason: spec.phase_reason.clone(),
        phase_progress: spec.phase_progress.clone(),
        created_at: spec.created_at.clone(),
        updated_at: spec.updated_at.clone(),
        command: spec.command.clone(),
        tty: spec.tty,
        node_id: spec.node_id,
        node_name: spec.node_name.clone(),
        slot_ids: spec.slot_ids.clone(),
        slot_id: spec.slot_id,
        cpu_millis: spec.cpu_millis,
        memory_bytes: spec.memory_bytes,
        gpu_count: spec.gpu_count,
        gpu_device_ids: spec.gpu_device_ids.clone(),
        restart_policy: spec.restart_policy.clone(),
        termination_grace_period_secs: spec.termination_grace_period_secs,
        pre_stop_command: spec.pre_stop_command.clone(),
        liveness: spec.liveness.clone(),
        env: spec.env.clone(),
        registry_auth: spec.registry_auth.clone(),
        secret_files: spec.secret_files.clone(),
        volumes: spec.volumes.clone(),
        networks: spec.networks.clone(),
        ports: Vec::new(),
        owner: spec.owner.clone(),
        lease_id: spec.lease_id,
        lease_coordinator_node_id: spec.lease_coordinator_node_id,
        admission_group_id: spec.admission_group_id,
        admission_state: spec.admission_state,
        task_epoch: spec.task_epoch,
        phase_version: spec.phase_version,
        launch_attempt: spec.launch_attempt,
        last_terminal_observed_launch: spec.last_terminal_observed_launch,
        definition_complete: true,
    }
}

/// Builds a compact diagnostic string for one job and workload across remaining nodes.
async fn describe_remaining_job_state(
    nodes: &[TestNode],
    job_id: Uuid,
    workload_id: Uuid,
) -> String {
    let mut entries = Vec::with_capacity(nodes.len());
    for node in nodes {
        let job = match inspect_job(&node.node.clients.cluster.jobs, job_id).await {
            Ok(detail) => {
                let attempts = detail
                    .attempts
                    .iter()
                    .map(|attempt| {
                        format!(
                            "{}:active={}:last={}",
                            attempt.workload_id, attempt.is_active, attempt.is_last
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                format!(
                    "job={:?}/attempts={}/active={:?}/detail={:?}/attempt_rows=[{}]",
                    detail.snapshot.status,
                    detail.snapshot.attempts_started,
                    detail.snapshot.active_workload_id,
                    detail.snapshot.status_detail,
                    attempts
                )
            }
            Err(err) => format!("job=<list error: {err}>"),
        };
        let workload = match node
            .node
            .controllers
            .workloads
            .inspect_workload(workload_id)
            .await
        {
            Ok(workload) => format!(
                "workload={:?}/host={}/reason={:?}",
                workload.state, workload.node_id, workload.phase_reason
            ),
            Err(err) => format!("workload=<inspect error: {err}>"),
        };
        entries.push(format!("{}: {job}; {workload}", node.id()));
    }
    entries.join(" | ")
}

/// Decodes one required UUID from a 16-byte protocol field.
fn read_uuid(data: capnp::data::Reader<'_>) -> Result<Uuid, capnp::Error> {
    let bytes = data.to_owned();
    let slice: [u8; 16] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| capnp::Error::failed("invalid uuid".to_string()))?;
    Ok(Uuid::from_bytes(slice))
}

/// Decodes one optional UUID from a protocol field that may be empty.
fn read_optional_uuid(data: capnp::data::Reader<'_>) -> Option<Uuid> {
    (data.len() == 16).then(|| {
        let bytes_owned = data.to_owned();
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(bytes_owned.as_slice());
        Uuid::from_bytes(bytes)
    })
}

/// Decodes one optional text field from the public jobs schema.
fn read_optional_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

/// Waits until a job exposes a different active workload than one optional previous attempt.
async fn wait_for_active_workload_transition(
    client: &jobs::Client,
    job_id: Uuid,
    previous: Option<Uuid>,
    timeout: Duration,
) -> Option<Uuid> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let jobs = list_jobs(client).await.expect("list jobs");
        if let Some(workload_id) = jobs
            .into_iter()
            .find(|job| job.id == job_id)
            .and_then(|job| job.active_workload_id)
            .filter(|workload_id| Some(*workload_id) != previous)
        {
            return Some(workload_id);
        }
        if tokio::time::Instant::now() >= deadline {
            return None;
        }
        sleep(Duration::from_millis(100)).await;
    }
}

/// Returns the deterministic rendezvous owner for one job from the provided cluster node ids.
fn select_job_owner_for_test(job_id: Uuid, candidates: &[Uuid]) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = job_owner_score_for_test(job_id, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => best = Some((*node_id, score)),
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Computes the same rendezvous score used by the job controller to select one owner.
fn job_owner_score_for_test(job_id: Uuid, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"job-owner");
    hasher.update(job_id.as_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Returns the cluster node ids in a deterministic slice order.
fn cluster_ids(cluster: &[TestNode]) -> Vec<Uuid> {
    cluster.iter().map(TestNode::id).collect()
}

/// Resolves the controllable runtime backend hosting one workload by node id.
fn backend_for_node(
    backends_by_node: &HashMap<Uuid, Arc<ControllableExitRuntimeBackend>>,
    node_id: Uuid,
) -> Arc<ControllableExitRuntimeBackend> {
    backends_by_node
        .get(&node_id)
        .cloned()
        .expect("backend node")
}

/// Builds a compact diagnostic string describing synthetic runtime exits emitted by test backends.
async fn describe_backend_exit_events(
    backends_by_node: &HashMap<Uuid, Arc<ControllableExitRuntimeBackend>>,
) -> String {
    let mut rows = Vec::with_capacity(backends_by_node.len());
    for (node_id, backend) in backends_by_node {
        let events = backend
            .emitted_exits
            .lock()
            .await
            .iter()
            .map(|(workload_id, exit_code)| format!("{workload_id}:{exit_code}"))
            .collect::<Vec<_>>()
            .join(",");
        rows.push(format!("{node_id}=[{events}]"));
    }
    rows.sort();
    rows.join(" | ")
}

/// Creates one restartable headless node backed by the provided durable state and runtime.
async fn create_restartable_job_node(
    db: Arc<mantissa_store::database::Database>,
    self_id: Uuid,
    keys: HeadlessKeys,
    runtime_backend: Arc<dyn RuntimeBackend + Send + Sync>,
    local_volume_root: PathBuf,
) -> Box<HeadlessNode> {
    HeadlessNode::new_with(
        db,
        self_id,
        keys,
        HeadlessConfig {
            images: Some(mantissa::images::ImageService::test_images()),
            listen_addr: "127.0.0.1:0".to_string(),
            transport: HeadlessTransport::Inproc,
            root_schema_override: None,
            sync_tick: Some(Duration::from_millis(100)),
            sync_fanout: None,
            global_metadata_sync_tick: Some(Duration::from_millis(100)),
            global_metadata_sync_fanout: None,
            gossip_tick: Some(Duration::from_millis(100)),
            gossip_fanout: None,
            network_reconcile_tick: None,
            network_attachment_refresh_tick: None,
            gossip_channel_capacity: None,
            task_runtime: None,
            runtime_set: Some(RuntimeSet::singleton(
                IN_MEMORY_RUNTIME_BACKEND_KIND,
                runtime_backend,
            )),
            local_volume_root: Some(local_volume_root),
            master_key_kdf_params: None,
            store_gc_config: None,
            service_timing: None,
            runtime_health: None,
            replicated_volumes: None,
        },
    )
    .await
    .expect("start restartable job node")
}

#[derive(Default)]
/// Emits controllable runtime exit events for started workloads.
///
/// Jobs need real runtime-backed terminal transitions for success, retry, and
/// restart coverage. This backend keeps the shared in-memory runtime behavior
/// but lets tests inject one explicit exit signal for a chosen workload id.
struct ControllableExitRuntimeBackend {
    inner: InMemoryRuntimeBackend,
    runtime_ids_by_workload: AsyncMutex<HashMap<Uuid, String>>,
    exit_codes_by_workload: AsyncMutex<HashMap<Uuid, i32>>,
    runtime_events_tx: AsyncMutex<Option<RuntimeEvents>>,
    pending_runtime_events: AsyncMutex<Vec<String>>,
    emitted_exits: AsyncMutex<Vec<(Uuid, i32)>>,
}

impl ControllableExitRuntimeBackend {
    /// Waits until the backend has created a runtime instance for one workload.
    async fn wait_for_runtime_instance(&self, workload_id: Uuid, timeout: Duration) -> bool {
        wait_until(timeout, Duration::from_millis(25), || async {
            self.runtime_ids_by_workload
                .lock()
                .await
                .contains_key(&workload_id)
        })
        .await
    }

    /// Emits one explicit task-exit event for the selected workload id.
    ///
    /// The exit code is recorded before the in-memory instance is stopped so normal reconciliation
    /// cannot inspect a stopped runtime with no exit code and convert it into a generic failure.
    async fn signal_workload_exit(
        &self,
        workload_id: Uuid,
        exit_code: i32,
    ) -> Result<(), RuntimeError> {
        if !self
            .wait_for_runtime_instance(workload_id, Duration::from_secs(5))
            .await
        {
            return Err(RuntimeError::NotFound(format!(
                "runtime instance for workload {workload_id}"
            )));
        }

        let runtime_id = self
            .runtime_ids_by_workload
            .lock()
            .await
            .get(&workload_id)
            .cloned()
            .ok_or_else(|| {
                RuntimeError::NotFound(format!("runtime instance for workload {workload_id}"))
            })?;
        self.exit_codes_by_workload
            .lock()
            .await
            .insert(workload_id, exit_code);
        self.inner.stop_instance(&runtime_id, None).await?;

        self.emitted_exits
            .lock()
            .await
            .push((workload_id, exit_code));
        let sender = self.runtime_events_tx.lock().await.clone();
        if let Some(sender) = sender {
            sender.changed(&runtime_id);
        } else {
            self.pending_runtime_events.lock().await.push(runtime_id);
        }
        Ok(())
    }
}

/// Adds controlled exit codes to in-memory runtime snapshots seen by reconciliation.
///
/// The shared in-memory backend only knows whether an instance is running. This wrapper carries the
/// exit code supplied by the test so reconciliation can read it through inspect.
fn apply_controlled_exit_code(info: &mut RuntimeInfo, exit_codes_by_workload: &HashMap<Uuid, i32>) {
    let Some(workload_id) = info
        .labels
        .get("mantissa.workload_id")
        .and_then(|raw| Uuid::parse_str(raw).ok())
    else {
        return;
    };
    let Some(exit_code) = exit_codes_by_workload.get(&workload_id).copied() else {
        return;
    };
    info.state.exit_code = Some(exit_code);
}

#[async_trait]
impl RuntimeBackend for ControllableExitRuntimeBackend {
    async fn create_instance(&self, request: RuntimeCreateRequest) -> Result<String, RuntimeError> {
        let workload_id = request
            .labels
            .as_ref()
            .and_then(|labels| labels.get("mantissa.workload_id"))
            .and_then(|raw| Uuid::parse_str(raw).ok());
        let runtime_id = self.inner.create_instance(request).await?;
        if let Some(workload_id) = workload_id {
            self.runtime_ids_by_workload
                .lock()
                .await
                .insert(workload_id, runtime_id.clone());
        }
        Ok(runtime_id)
    }

    /// Prepares this test runtime before the manager provisions workload attachments.
    async fn prepare_instance(&self, runtime_id: &str) -> Result<(), RuntimeError> {
        self.inner.prepare_instance(runtime_id).await
    }

    /// Starts the wrapped workload after its host links and runtime networks are ready.
    async fn start_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
        self.inner.start_instance(runtime_id).await
    }

    /// Preserves the wrapped runtime's target for each requested network.
    async fn network_attachment_target(
        &self,
        runtime_id: &str,
        network_id: Uuid,
    ) -> RuntimeResult<Option<RuntimeAttachmentTarget>> {
        self.inner
            .network_attachment_target(runtime_id, network_id)
            .await
    }

    /// Configures the wrapped runtime's networks before its payload starts.
    async fn configure_instance_networks(
        &self,
        runtime_id: &str,
        networks: &[RuntimeNetworkConfig],
    ) -> RuntimeResult<()> {
        self.inner
            .configure_instance_networks(runtime_id, networks)
            .await
    }

    async fn stop_instance(
        &self,
        runtime_id: &str,
        timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        self.inner.stop_instance(runtime_id, timeout).await
    }

    async fn restart_instance(
        &self,
        runtime_id: &str,
        timeout: Option<Duration>,
    ) -> Result<(), RuntimeError> {
        self.inner.restart_instance(runtime_id, timeout).await
    }

    async fn remove_instance(
        &self,
        runtime_id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> Result<(), RuntimeError> {
        let workload_id = {
            let runtime_ids = self.runtime_ids_by_workload.lock().await;
            runtime_ids
                .iter()
                .find_map(|(workload_id, current_runtime_id)| {
                    (current_runtime_id == runtime_id).then_some(*workload_id)
                })
        };
        if let Some(workload_id) = workload_id {
            self.runtime_ids_by_workload
                .lock()
                .await
                .remove(&workload_id);
            self.exit_codes_by_workload
                .lock()
                .await
                .remove(&workload_id);
        }
        self.inner
            .remove_instance(runtime_id, force, remove_volumes)
            .await
    }

    /// Overlays controlled exits on the requested inventory so job retry tests observe failures.
    async fn list_instances(
        &self,
        scope: RuntimeListScope,
    ) -> Result<Vec<RuntimeInfo>, RuntimeError> {
        let mut instances = self.inner.list_instances(scope).await?;
        let exit_codes = self.exit_codes_by_workload.lock().await.clone();
        for instance in &mut instances {
            apply_controlled_exit_code(instance, &exit_codes);
        }
        Ok(instances)
    }

    async fn inspect_instance(&self, runtime_id: &str) -> Result<RuntimeInfo, RuntimeError> {
        let mut info = self.inner.inspect_instance(runtime_id).await?;
        let exit_codes = self.exit_codes_by_workload.lock().await;
        apply_controlled_exit_code(&mut info, &exit_codes);
        Ok(info)
    }

    async fn pull_image(
        &self,
        image: &str,
        registry_auth: Option<&mantissa::runtime::registry_auth::RegistryAuth>,
    ) -> Result<(), RuntimeError> {
        self.inner.pull_image(image, registry_auth).await
    }

    fn capabilities(&self) -> RuntimeCapabilities {
        let mut capabilities = self.inner.capabilities();
        capabilities.lifecycle_events = true;
        capabilities
    }

    async fn watch_runtime_events(&self, events_tx: RuntimeEvents) -> Result<(), RuntimeError> {
        let pending = {
            let mut pending = self.pending_runtime_events.lock().await;
            std::mem::take(&mut *pending)
        };
        *self.runtime_events_tx.lock().await = Some(events_tx.clone());
        for event in pending {
            events_tx.changed(&event);
        }
        events_tx.closed().await;
        Ok(())
    }
}
