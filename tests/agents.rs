#[macro_use]
mod common;

use async_trait::async_trait;
use chrono::{Duration as ChronoDuration, Utc};
use common::convergence::wait_until;
use common::testkit::{RuntimeBackendOverrideGuard, TestNode};
use mantissa::runtime::resources::RuntimeOverhead;
use mantissa::runtime::testing::InMemoryRuntimeBackend;
use mantissa::runtime::types::{
    RuntimeAttachOptions, RuntimeAttachmentTarget, RuntimeBackend, RuntimeCreateRequest,
    RuntimeEvents, RuntimeExecOptions, RuntimeExecResult, RuntimeInfo, RuntimeListScope,
    RuntimeLogFrame, RuntimeLogsOptions, RuntimeNetworkConfig, RuntimeResult,
    RuntimeSupportContract, RuntimeSupportProfile,
};
use mantissa::task::types::{TaskStateFilter, TaskValue};
use mantissa::workload::model::{ExecutionPlatform, IsolationMode};
use mantissa::workload::model::{
    WorkloadAdmissionState, WorkloadPhase, WorkloadSpec, WorkloadStateFilter,
};
use mantissa::workload::types::{WorkloadAdmissionMode, WorkloadDeploymentPolicy};
use mantissa_protocol::agents::{
    AgentRunStatus as ProtoAgentRunStatus, AgentSessionStatus as ProtoAgentSessionStatus, agents,
};
use mantissa_store::uuid_key::UuidKey;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex as AsyncMutex;
use tokio::sync::mpsc::{Receiver as MpscReceiver, Sender as MpscSender};
use uuid::Uuid;

const OVERCOMMITTED_CPU_MILLIS: u64 = 500_000;
const OVERCOMMITTED_MEMORY_BYTES: u64 = 8 * 1024 * 1024 * 1024;

local_test!(agents_reject_unknown_selectors_before_admission, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;
    let controllers = &node.node.controllers;
    let scheduler = controllers
        .scheduler
        .snapshot()
        .await
        .expect("read scheduler");
    let cases = [
        ("unknown", "sandboxed", "invalid execution platform"),
        ("oci", "unknown", "invalid isolation mode"),
        ("oci", "", "invalid isolation mode"),
    ];

    for (platform, isolation, expected_error) in cases {
        let mut request = node.node.clients.cluster.agents.submit_request();
        {
            let mut session = request.get().init_session();
            session.set_id(Uuid::new_v4().as_bytes());
            session.set_name("invalid-agent");
            session.set_image("ghcr.io/mantissa/demo-agent:latest");
            session.set_cpu_millis(250);
            session.set_memory_bytes(128 << 20);
            session.set_pending_input("start a run");
            session.set_execution_platform(platform);
            session.set_isolation_mode(isolation);
        }

        let error = request
            .send()
            .promise
            .await
            .err()
            .expect("invalid RPC must be rejected");

        assert!(error.to_string().contains(expected_error), "{error}");
    }

    assert!(
        controllers
            .agents
            .list_sessions()
            .expect("agent sessions")
            .is_empty()
    );
    assert!(
        controllers
            .agents
            .list_runs(None)
            .expect("agent runs")
            .is_empty()
    );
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

local_test!(
    agents_submit_launches_sandbox_run_and_returns_to_waiting_input,
    {
        let _guard = RuntimeBackendOverrideGuard::install_default();
        let node = TestNode::new().await;

        let session_id = submit_agent_session(
            &node.node.clients.cluster.agents,
            "demo-agent",
            Some("solve the task"),
            Some("oci-default"),
        )
        .await
        .expect("submit agent session");

        let (run_id, workload_id) =
            wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;

        let task = node
            .node
            .controllers
            .workloads
            .inspect_workload(workload_id)
            .await
            .expect("inspect agent workload");
        assert_eq!(task.execution_platform, ExecutionPlatform::Oci);
        assert_eq!(task.isolation_mode, IsolationMode::Sandboxed);
        assert_eq!(task.isolation_profile.as_deref(), Some("oci-default"));

        let mut exited_task = task.clone();
        exited_task.state = WorkloadPhase::Exited(0);
        exited_task.updated_at = Utc::now().to_rfc3339();
        node.node
            .stores
            .workloads
            .upsert(
                &UuidKey::from(workload_id),
                task_spec_to_value(&exited_task).into(),
            )
            .await
            .expect("persist successful agent workload state");

        assert!(
            wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
                let client = node.node.clients.cluster.agents.clone();
                async move {
                    let sessions = list_sessions(&client).await.expect("list agent sessions");
                    let runs = list_runs(&client, Some(session_id))
                        .await
                        .expect("list agent runs");
                    sessions.iter().any(|session| {
                        session.id == session_id
                            && session.status == ProtoAgentSessionStatus::WaitingInput
                            && session.active_run_id.is_none()
                            && session.last_run_id == Some(run_id)
                    }) && runs.iter().any(|run| {
                        run.id == run_id
                            && run.status == ProtoAgentRunStatus::Succeeded
                            && run.workload_id == Some(workload_id)
                            && run.exit_code == Some(0)
                    })
                }
            })
            .await,
            "agent session should return to waiting_input after a successful sandbox exit"
        );
    }
);

local_test!(agents_gang_admission_records_grouped_run_workload, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session_with_options(
        &node.node.clients.cluster.agents,
        "gang-agent",
        AgentSessionSubmitOptions {
            initial_input: Some("solve the task"),
            admission_mode: Some(WorkloadAdmissionMode::Gang),
            ..AgentSessionSubmitOptions::default()
        },
    )
    .await
    .expect("submit gang-admitted agent session");

    let (_run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    let workload = node
        .node
        .controllers
        .workloads
        .inspect_workload(workload_id)
        .await
        .expect("inspect gang agent workload");
    assert!(
        workload.admission_group_id.is_some(),
        "gang agent run should record an admission group id"
    );
    assert_eq!(
        workload.admission_state,
        WorkloadAdmissionState::GroupCommitted,
        "gang agent run should become runnable only after group commit"
    );
});

local_test!(
    agents_gang_capacity_failure_keeps_run_pending_without_workload,
    {
        let _guard = RuntimeBackendOverrideGuard::install_default();
        let node = TestNode::new().await;

        let session_id = submit_agent_session_with_options(
            &node.node.clients.cluster.agents,
            "gang-agent-overcommit",
            AgentSessionSubmitOptions {
                initial_input: Some("solve the task"),
                admission_mode: Some(WorkloadAdmissionMode::Gang),
                cpu_millis: Some(OVERCOMMITTED_CPU_MILLIS),
                memory_bytes: Some(OVERCOMMITTED_MEMORY_BYTES),
                ..AgentSessionSubmitOptions::default()
            },
        )
        .await
        .expect("submit overcommitted gang-admitted agent session");

        assert!(
            wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
                let client = node.node.clients.cluster.agents.clone();
                async move {
                    let runs = list_runs(&client, Some(session_id))
                        .await
                        .expect("list agent runs");
                    runs.iter().any(|run| {
                        run.status == ProtoAgentRunStatus::Pending
                            && run.workload_id.is_none()
                            && run.status_detail.as_deref().is_some_and(|detail| {
                                detail.contains("waiting for sandbox placement")
                                    && detail.contains("not enough schedulable slots or resources")
                            })
                    })
                }
            })
            .await,
            "overcommitted gang agent run should stay pending without a workload"
        );

        let workloads = node
            .node
            .controllers
            .workloads
            .list_workloads(&TaskStateFilter::all())
            .await
            .expect("list workloads after failed gang agent admission");
        assert!(
            workloads
                .iter()
                .filter_map(|workload| workload.agent_run_owner())
                .all(|owner| owner.session_id != session_id),
            "retryable gang admission should not leak agent-owned workload rows"
        );
    }
);

local_test!(agents_inspect_returns_session_and_run_history, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session(
        &node.node.clients.cluster.agents,
        "inspect-agent",
        Some("summarize the repo"),
        Some("oci-default"),
    )
    .await
    .expect("submit agent session");

    let (run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;

    // Only the agent controller may terminate this run through its sandbox.
    let error =
        mantissa_client::sandboxes::terminate(&node.node.clients.cluster.sandboxes, workload_id)
            .await
            .expect_err("agent runs must be hidden from sandbox operations");
    let failure = error
        .downcast_ref::<mantissa_client::sandboxes::SandboxError>()
        .expect("sandbox error");
    assert_eq!(failure.code, mantissa_client::sandboxes::Code::NotFound);

    let mut request = node.node.clients.cluster.agents.inspect_request();
    request.get().set_session_id(session_id.as_bytes());
    let response = request.send().promise.await.expect("inspect agent session");
    let reader = response.get().expect("inspect agent response");
    let session = reader.get_session().expect("inspect session payload");
    let runs = reader.get_runs().expect("inspect run payload");

    assert_eq!(
        read_uuid(session.get_id().expect("session id")).expect("parse session id"),
        session_id
    );
    assert_eq!(
        read_optional_uuid(session.get_active_run_id().expect("active run id")),
        Some(run_id)
    );
    assert_eq!(
        session
            .get_isolation_profile()
            .expect("session isolation profile")
            .to_str()
            .expect("profile utf8"),
        "oci-default"
    );
    assert!(runs.iter().any(|run| {
        read_uuid(run.get_id().expect("run id")).expect("parse run id") == run_id
            && read_optional_uuid(run.get_workload_id().expect("workload id")) == Some(workload_id)
    }));
});

local_test!(agents_submit_input_reuses_session_and_starts_new_run, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id =
        submit_agent_session(&node.node.clients.cluster.agents, "idle-agent", None, None)
            .await
            .expect("submit idle agent session");

    assert!(
        wait_until(Duration::from_secs(5), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                list_sessions(&client)
                    .await
                    .expect("list agent sessions")
                    .into_iter()
                    .any(|session| {
                        session.id == session_id
                            && session.status == ProtoAgentSessionStatus::WaitingInput
                            && session.active_run_id.is_none()
                    })
            }
        })
        .await,
        "new agent session without input should remain idle"
    );

    submit_agent_input(&node.node.clients.cluster.agents, session_id, "first turn")
        .await
        .expect("submit first input");

    let (first_run_id, first_workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    mark_workload_exited(&node, first_workload_id, 0).await;

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                list_sessions(&client)
                    .await
                    .expect("list agent sessions")
                    .into_iter()
                    .any(|session| {
                        session.id == session_id
                            && session.status == ProtoAgentSessionStatus::WaitingInput
                            && session.active_run_id.is_none()
                            && session.last_run_id == Some(first_run_id)
                    })
            }
        })
        .await,
        "agent session should become idle again after the first run succeeds"
    );

    submit_agent_input(&node.node.clients.cluster.agents, session_id, "second turn")
        .await
        .expect("submit second input");

    let (second_run_id, second_workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    assert_ne!(second_run_id, first_run_id);
    assert_ne!(second_workload_id, first_workload_id);
});

local_test!(agents_retry_input_after_lost_reply, {
    let runtime = Arc::new(RecordingRuntimeBackend::new());
    let _guard = RuntimeBackendOverrideGuard::install(runtime.clone());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.agents;
    let session = submit_agent_session(client, "retry", None, None)
        .await
        .expect("submit idle session");
    let version = current_session(client, session)
        .await
        .expect("inspect idle session")
        .version;
    let run = Uuid::new_v4();

    let (first, retry) = tokio::join!(
        submit_turn(client, session, run, version, "write patch"),
        submit_turn(client, session, run, version, "write patch"),
    );
    first.expect("accept original input");
    retry.expect("acknowledge identical retry");

    let (active, workload) = wait_for_active_run(client, session).await;
    assert_eq!(active, run);
    assert_eq!(workload, run);
    assert_eq!(runtime.create_requests.lock().await.len(), 1);
    assert!(
        runtime
            .last_create_request()
            .await
            .expect("recorded runtime launch")
            .session_disk
            .is_none()
    );

    let conflict = submit_turn(client, session, run, version, "different prompt").await;
    assert!(
        conflict.is_err(),
        "a retry cannot replace the original prompt"
    );

    mark_workload_exited(&node, workload, 0).await;
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(100),
            || async {
                current_session(client, session)
                    .await
                    .expect("inspect completed session")
                    .active_run_id
                    .is_none()
            }
        )
        .await,
        "run did not return to idle"
    );

    submit_turn(client, session, run, version, "write patch")
        .await
        .expect("late retry");
    let stale = submit_turn(client, session, Uuid::new_v4(), version, "next prompt").await;
    assert!(stale.is_err(), "stale session version accepted a new input");
    assert_eq!(
        list_runs(client, Some(session))
            .await
            .expect("list submitted runs")
            .len(),
        1
    );
    assert_eq!(runtime.create_requests.lock().await.len(), 1);
});

local_test!(agents_cancel_before_placement_never_starts_a_vm, {
    let runtime = Arc::new(RecordingRuntimeBackend::new());
    let _guard = RuntimeBackendOverrideGuard::install(runtime.clone());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.agents;
    let session = submit_agent_session_with_options(
        client,
        "blocked",
        AgentSessionSubmitOptions {
            initial_input: Some("do not run"),
            cpu_millis: Some(OVERCOMMITTED_CPU_MILLIS),
            ..Default::default()
        },
    )
    .await
    .expect("submit blocked turn");

    cancel_agent_session(client, session)
        .await
        .expect("cancel blocked turn");

    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(100),
            || async {
                let runs = list_runs(client, Some(session))
                    .await
                    .expect("list cancelled runs");
                runs.len() == 1 && runs[0].status == ProtoAgentRunStatus::Cancelled
            }
        )
        .await,
        "cancelled input remained active"
    );
    assert!(runtime.last_create_request().await.is_none());
});

local_test!(agents_shutdown_during_admission_waits_for_stop, {
    let runtime = Arc::new(RecordingRuntimeBackend {
        resume_create: Some(tokio::sync::Notify::new()),
        ..Default::default()
    });
    let _guard = RuntimeBackendOverrideGuard::install(runtime.clone());
    let node = TestNode::new().await;
    let client = &node.node.clients.cluster.agents;

    for (name, terminal) in [
        ("cancel", ProtoAgentSessionStatus::WaitingInput),
        ("close", ProtoAgentSessionStatus::Closed),
    ] {
        runtime.create_requests.lock().await.clear();
        let session = submit_agent_session(client, name, Some("race launch"), None)
            .await
            .expect("submit turn");
        wait_for_runtime_create_request(&runtime).await;

        if terminal == ProtoAgentSessionStatus::Closed {
            close_agent_session(client, session)
                .await
                .expect("request close");
        } else {
            cancel_agent_session(client, session)
                .await
                .expect("request cancellation");
        }

        let active = current_session(client, session)
            .await
            .expect("inspect active session")
            .active_run_id;
        assert!(
            active.is_some(),
            "{name} acknowledged before launch finished"
        );
        runtime
            .resume_create
            .as_ref()
            .expect("launch barrier")
            .notify_one();

        assert!(
            wait_until(
                Duration::from_secs(12),
                Duration::from_millis(100),
                || async {
                    list_sessions(client)
                        .await
                        .expect("inspect session after shutdown")
                        .iter()
                        .any(|current| current.id == session && current.status == terminal)
                }
            )
            .await,
            "{name} did not finish after workload stop"
        );
        let runs = list_runs(client, Some(session))
            .await
            .expect("read cancelled run");
        assert_eq!(runs[0].status, ProtoAgentRunStatus::Cancelled);
        assert_eq!(runtime.create_requests.lock().await.len(), 1);
    }
});

local_test!(
    agents_sync_session_metadata_and_deletions_without_transferring_ownership,
    {
        let _guard = RuntimeBackendOverrideGuard::install_factory(Arc::new(|| {
            Arc::new(RecordingRuntimeBackend::new())
        }));
        let nodes = TestNode::new_cluster_inproc(2).await.expect("create peers");
        let bound_node = &nodes[0].node;
        let peer = &nodes[1].node;
        let client = &bound_node.clients.cluster.agents;
        let replica = &peer.clients.cluster.agents;
        let session = Uuid::new_v4();

        // Both workers can run Firecracker, but this ordinary image must stay
        // on the selected node even before the session has its first input.
        let submit = |agents: &agents::Client| {
            let mut request = agents.submit_request();
            let mut builder = request.get().init_session();
            builder.set_id(session.as_bytes());
            builder.set_name("sync");
            builder.set_image("ghcr.io/mantissa/demo-agent:latest");
            builder.set_cpu_millis(250);
            builder.set_memory_bytes(128 << 20);
            builder.set_execution_platform("microvm");
            builder.set_isolation_mode("sandboxed");
            builder.set_filesystem_lifetime(mantissa_protocol::agents::FilesystemLifetime::Session);

            let mut constraint = builder.init_placement().init_constraints(1).get(0);
            constraint.reborrow().init_selector().set_node_id(());
            constraint.set_operator(mantissa_protocol::workload::PlacementConstraintOperator::Eq);
            constraint.set_value(bound_node.id.to_string().as_str());

            request.send().promise
        };

        let error = submit(replica)
            .await
            .err()
            .expect("an excluded worker must reject the binding");
        assert!(error.to_string().contains("cannot bind session"), "{error}");
        assert!(
            peer.controllers
                .agents
                .list_sessions()
                .expect("read sessions")
                .is_empty(),
            "a rejected binding must leave the session ID available"
        );

        submit(client).await.expect("bind on the selected worker");

        let converged = async || {
            wait_until(
                Duration::from_secs(15),
                Duration::from_millis(100),
                || async {
                    bound_node
                        .stores
                        .agents
                        .root_digest()
                        .await
                        .expect("read Agents root on the bound node")
                        == peer
                            .stores
                            .agents
                            .root_digest()
                            .await
                            .expect("read peer Agents root")
                },
            )
            .await
        };
        assert!(
            converged().await,
            "Agents roots did not converge after submission"
        );

        let observed = current_session(replica, session)
            .await
            .expect("read replicated session");
        assert_eq!(observed.bound_node_id, Some(bound_node.id));

        let error = submit_agent_input(replica, session, "run on the wrong worker")
            .await
            .expect_err("peer must refuse input for a private disk");
        assert!(
            error.to_string().contains(&bound_node.id.to_string()),
            "missing bound node ID in {error}"
        );
        assert!(
            close_agent_session(replica, session).await.is_err(),
            "peer closed a session it does not own"
        );

        close_agent_session(client, session)
            .await
            .expect("close session");
        delete_agent_session(client, session)
            .await
            .expect("delete session");

        assert!(
            converged().await,
            "Agents roots did not converge after deletion"
        );
        assert!(
            peer.stores
                .agents
                .has_tombstone(&UuidKey::from(session))
                .expect("read peer tombstone")
        );
    }
);

local_test!(agents_submit_nono_run_projects_runtime_sandbox_policy, {
    let runtime_backend = Arc::new(RecordingRuntimeBackend::new());
    let _guard = RuntimeBackendOverrideGuard::install(runtime_backend.clone());
    let node = TestNode::new().await;

    let session_id = submit_agent_session_with_options(
        &node.node.clients.cluster.agents,
        "nono-agent",
        AgentSessionSubmitOptions {
            initial_input: Some("inspect the workspace"),
            isolation_profile: Some("nono-default"),
            workspace_directory: Some("/workspace"),
            allow_network: false,
            allow_write: true,
            admission_mode: None,
            cpu_millis: None,
            memory_bytes: None,
            deployment_policy: None,
        },
    )
    .await
    .expect("submit nono agent session");

    let (_run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    let create_request = wait_for_runtime_create_request(runtime_backend.as_ref()).await;

    assert_eq!(create_request.execution_platform, ExecutionPlatform::Oci);
    assert_eq!(create_request.isolation_mode, IsolationMode::Sandboxed);
    assert_eq!(
        create_request.isolation_profile.as_deref(),
        Some("nono-default")
    );

    let policy = create_request
        .sandbox_policy
        .expect("nono-backed agent runs should carry a runtime sandbox policy");
    assert_eq!(
        policy.working_directory.as_deref(),
        Some(Path::new("/workspace"))
    );
    assert_eq!(
        policy.network,
        mantissa::runtime::types::RuntimeSandboxNetworkMode::Blocked
    );
    assert!(policy.filesystem.iter().any(|rule| {
        rule.path == Path::new("/workspace")
            && rule.access == mantissa::runtime::types::RuntimeSandboxAccessMode::ReadWrite
    }));
    assert!(policy.filesystem.iter().any(|rule| {
        rule.path == Path::new("/tmp")
            && rule.access == mantissa::runtime::types::RuntimeSandboxAccessMode::ReadWrite
    }));
    assert!(policy.filesystem.iter().any(|rule| {
        rule.path == Path::new("/var/tmp")
            && rule.access == mantissa::runtime::types::RuntimeSandboxAccessMode::ReadWrite
    }));

    mark_workload_exited(&node, workload_id, 0).await;
});

local_test!(
    agents_progress_deadline_fails_queued_run_without_capacity,
    {
        let _guard = RuntimeBackendOverrideGuard::install_default();
        let node = TestNode::new().await;

        let session_id = submit_agent_session_with_options(
            &node.node.clients.cluster.agents,
            "agent-progress-deadline",
            AgentSessionSubmitOptions {
                initial_input: Some("start"),
                deployment_policy: Some(WorkloadDeploymentPolicy {
                    progress_deadline_secs: 1,
                    healthy_deadline_secs: 600,
                    min_healthy_secs: 1,
                }),
                cpu_millis: Some(OVERCOMMITTED_CPU_MILLIS),
                memory_bytes: Some(OVERCOMMITTED_MEMORY_BYTES),
                ..AgentSessionSubmitOptions::default()
            },
        )
        .await
        .expect("submit capacity-blocked agent session");

        assert!(
            wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
                let client = node.node.clients.cluster.agents.clone();
                async move {
                    let sessions = list_sessions(&client).await.expect("list agent sessions");
                    let runs = list_runs(&client, Some(session_id))
                        .await
                        .expect("list agent runs");
                    sessions.iter().any(|session| {
                        session.id == session_id
                            && session.status == ProtoAgentSessionStatus::Failed
                            && session.status_detail.as_deref().is_some_and(|detail| {
                                detail.contains("deployment progress deadline")
                            })
                    }) && runs.iter().any(|run| {
                        run.status == ProtoAgentRunStatus::Failed
                            && run.status_detail.as_deref().is_some_and(|detail| {
                                detail.contains("deployment progress deadline")
                            })
                    })
                }
            })
            .await,
            "agent run should fail once queued placement exceeds the progress deadline"
        );
    }
);

local_test!(agents_healthy_deadline_fails_bootstrapping_workload, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session_with_options(
        &node.node.clients.cluster.agents,
        "agent-healthy-deadline",
        AgentSessionSubmitOptions {
            initial_input: Some("start"),
            deployment_policy: Some(WorkloadDeploymentPolicy {
                progress_deadline_secs: 600,
                healthy_deadline_secs: 1,
                min_healthy_secs: 1,
            }),
            ..AgentSessionSubmitOptions::default()
        },
    )
    .await
    .expect("submit agent session with short healthy deadline");
    let (run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;

    mark_workload_phase_with_created_at(
        &node,
        workload_id,
        WorkloadPhase::Pulling,
        Utc::now() - ChronoDuration::seconds(2),
    )
    .await;

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                let sessions = list_sessions(&client).await.expect("list agent sessions");
                let runs = list_runs(&client, Some(session_id))
                    .await
                    .expect("list agent runs");
                sessions.iter().any(|session| {
                    session.id == session_id
                        && session.status == ProtoAgentSessionStatus::Failed
                        && session
                            .status_detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("healthy deadline"))
                }) && runs.iter().any(|run| {
                    run.id == run_id
                        && run.status == ProtoAgentRunStatus::Failed
                        && run
                            .status_detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains("healthy deadline"))
                })
            }
        })
        .await,
        "agent run should fail once the launched workload exceeds its healthy deadline"
    );
});

local_test!(agents_cancel_active_run_returns_session_to_waiting_input, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session(
        &node.node.clients.cluster.agents,
        "cancel-agent",
        Some("cancel this run"),
        None,
    )
    .await
    .expect("submit cancellable agent session");

    let (run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    cancel_agent_session(&node.node.clients.cluster.agents, session_id)
        .await
        .expect("cancel active agent session");
    mark_workload_phase(&node, workload_id, WorkloadPhase::Stopped).await;

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                let sessions = list_sessions(&client).await.expect("list agent sessions");
                let runs = list_runs(&client, Some(session_id))
                    .await
                    .expect("list agent runs");
                sessions.iter().any(|session| {
                    session.id == session_id
                        && session.status == ProtoAgentSessionStatus::WaitingInput
                        && session.active_run_id.is_none()
                        && session.last_run_id == Some(run_id)
                }) && runs.iter().any(|run| {
                    run.id == run_id
                        && run.status == ProtoAgentRunStatus::Cancelled
                        && run.workload_id == Some(workload_id)
                })
            }
        })
        .await,
        "cancelled agent run should return the session to waiting_input"
    );
});

local_test!(agents_close_active_run_transitions_to_closed, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session(
        &node.node.clients.cluster.agents,
        "close-agent",
        Some("close this session"),
        None,
    )
    .await
    .expect("submit closable agent session");

    let (run_id, workload_id) =
        wait_for_active_run(&node.node.clients.cluster.agents, session_id).await;
    close_agent_session(&node.node.clients.cluster.agents, session_id)
        .await
        .expect("close active agent session");

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                list_sessions(&client)
                    .await
                    .expect("list agent sessions")
                    .into_iter()
                    .any(|session| {
                        session.id == session_id
                            && session.status == ProtoAgentSessionStatus::Closing
                            && session.active_run_id == Some(run_id)
                    })
            }
        })
        .await,
        "closing an active session should expose the closing intermediary state"
    );

    mark_workload_phase(&node, workload_id, WorkloadPhase::Stopped).await;

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                let sessions = list_sessions(&client).await.expect("list agent sessions");
                let runs = list_runs(&client, Some(session_id))
                    .await
                    .expect("list agent runs");
                sessions.iter().any(|session| {
                    session.id == session_id
                        && session.status == ProtoAgentSessionStatus::Closed
                        && session.active_run_id.is_none()
                        && session.last_run_id == Some(run_id)
                }) && runs.iter().any(|run| {
                    run.id == run_id
                        && run.status == ProtoAgentRunStatus::Cancelled
                        && run.workload_id == Some(workload_id)
                })
            }
        })
        .await,
        "closed agent session should retain the cancelled last run"
    );
});

local_test!(agents_delete_closed_session_removes_session_and_runs, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let session_id = submit_agent_session(
        &node.node.clients.cluster.agents,
        "delete-agent",
        None,
        None,
    )
    .await
    .expect("submit deletable agent session");

    close_agent_session(&node.node.clients.cluster.agents, session_id)
        .await
        .expect("close idle agent session");
    delete_agent_session(&node.node.clients.cluster.agents, session_id)
        .await
        .expect("delete closed agent session");

    assert!(
        wait_until(Duration::from_secs(10), Duration::from_millis(100), || {
            let client = node.node.clients.cluster.agents.clone();
            async move {
                let sessions = list_sessions(&client).await.expect("list agent sessions");
                let runs = list_runs(&client, Some(session_id))
                    .await
                    .expect("list agent runs");
                sessions.into_iter().all(|session| session.id != session_id) && runs.is_empty()
            }
        })
        .await,
        "deleted agent sessions should disappear together with their run history"
    );
});

#[derive(Clone, Default)]
struct AgentSessionSubmitOptions<'a> {
    initial_input: Option<&'a str>,
    isolation_profile: Option<&'a str>,
    workspace_directory: Option<&'a str>,
    allow_network: bool,
    allow_write: bool,
    admission_mode: Option<WorkloadAdmissionMode>,
    cpu_millis: Option<u64>,
    memory_bytes: Option<u64>,
    deployment_policy: Option<WorkloadDeploymentPolicy>,
}

#[derive(Clone)]
struct AgentSessionSnapshot {
    id: Uuid,
    bound_node_id: Option<Uuid>,
    version: u64,
    status: ProtoAgentSessionStatus,
    status_detail: Option<String>,
    active_run_id: Option<Uuid>,
    last_run_id: Option<Uuid>,
}

#[derive(Clone)]
struct AgentRunSnapshot {
    id: Uuid,
    status: ProtoAgentRunStatus,
    status_detail: Option<String>,
    workload_id: Option<Uuid>,
    exit_code: Option<i32>,
}

#[derive(Default)]
struct RecordingRuntimeBackend {
    inner: Arc<InMemoryRuntimeBackend>,
    create_requests: Arc<AsyncMutex<Vec<RuntimeCreateRequest>>>,
    resume_create: Option<tokio::sync::Notify>,
}

impl RecordingRuntimeBackend {
    /// Builds one recording wrapper around the shared in-memory runtime backend.
    fn new() -> Self {
        Self::default()
    }

    /// Returns the most recent runtime create request captured by the backend.
    async fn last_create_request(&self) -> Option<RuntimeCreateRequest> {
        self.create_requests.lock().await.last().cloned()
    }
}

#[async_trait]
impl RuntimeBackend for RecordingRuntimeBackend {
    /// Captures one runtime create request before forwarding it to the in-memory backend.
    async fn create_instance(&self, request: RuntimeCreateRequest) -> RuntimeResult<String> {
        self.create_requests.lock().await.push(request.clone());
        if let Some(resume) = &self.resume_create {
            resume.notified().await;
        }

        self.inner.create_instance(request).await
    }

    /// Prepares this test runtime before the manager provisions workload attachments.
    async fn prepare_instance(&self, runtime_id: &str) -> RuntimeResult<()> {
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
    ) -> RuntimeResult<()> {
        self.inner.stop_instance(runtime_id, timeout).await
    }

    /// Executes one non-interactive command through the wrapped backend.
    async fn exec_instance(
        &self,
        runtime_id: &str,
        command: &[String],
        timeout: Option<Duration>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.inner.exec_instance(runtime_id, command, timeout).await
    }

    /// Executes one streamed command through the wrapped backend.
    async fn exec_instance_stream(
        &self,
        runtime_id: &str,
        options: &RuntimeExecOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<RuntimeExecResult> {
        self.inner
            .exec_instance_stream(runtime_id, options, output_tx, input_rx)
            .await
    }

    /// Streams runtime logs through the wrapped backend.
    async fn stream_instance_logs(
        &self,
        runtime_id: &str,
        options: &RuntimeLogsOptions,
        logs_tx: MpscSender<RuntimeLogFrame>,
    ) -> RuntimeResult<()> {
        self.inner
            .stream_instance_logs(runtime_id, options, logs_tx)
            .await
    }

    /// Attaches to one running runtime instance through the wrapped backend.
    async fn attach_instance(
        &self,
        runtime_id: &str,
        options: &RuntimeAttachOptions,
        output_tx: MpscSender<RuntimeLogFrame>,
        input_rx: MpscReceiver<Vec<u8>>,
    ) -> RuntimeResult<()> {
        self.inner
            .attach_instance(runtime_id, options, output_tx, input_rx)
            .await
    }

    /// Restarts one in-memory runtime instance through the wrapped backend.
    async fn restart_instance(
        &self,
        runtime_id: &str,
        timeout: Option<Duration>,
    ) -> RuntimeResult<()> {
        self.inner.restart_instance(runtime_id, timeout).await
    }

    /// Removes one in-memory runtime instance through the wrapped backend.
    async fn remove_instance(
        &self,
        runtime_id: &str,
        force: bool,
        remove_volumes: bool,
    ) -> RuntimeResult<()> {
        self.inner
            .remove_instance(runtime_id, force, remove_volumes)
            .await
    }

    /// Lists in-memory runtime instances through the wrapped backend.
    async fn list_instances(&self, scope: RuntimeListScope) -> RuntimeResult<Vec<RuntimeInfo>> {
        self.inner.list_instances(scope).await
    }

    /// Returns inspect data for one runtime instance through the wrapped backend.
    async fn inspect_instance(&self, runtime_id: &str) -> RuntimeResult<RuntimeInfo> {
        self.inner.inspect_instance(runtime_id).await
    }

    /// Reports image presence using the wrapped in-memory backend.
    async fn image_present(&self, image: &str) -> RuntimeResult<bool> {
        self.inner.image_present(image).await
    }

    /// Treats image pulls as no-ops through the wrapped in-memory backend.
    async fn pull_image(
        &self,
        image: &str,
        registry_auth: Option<&mantissa::runtime::registry_auth::RegistryAuth>,
    ) -> RuntimeResult<()> {
        self.inner.pull_image(image, registry_auth).await
    }

    /// Reports the wrapped backend capabilities unchanged.
    fn capabilities(&self) -> mantissa::runtime::types::RuntimeCapabilities {
        self.inner.capabilities()
    }

    /// Lets the scheduler check both OCI runs and sessions bound to a Firecracker worker.
    fn advertised_support(&self) -> RuntimeSupportProfile {
        let features = self.capabilities().feature_flags();
        let mut microvm =
            RuntimeSupportContract::new(ExecutionPlatform::MicroVm, IsolationMode::Sandboxed, None);
        microvm.overhead = RuntimeOverhead {
            generation: 1,
            max_vcpus: 1,
            ..Default::default()
        };

        RuntimeSupportProfile::from_contracts(
            [
                RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Standard, None),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Standard,
                    Some("default"),
                ),
                RuntimeSupportContract::new(ExecutionPlatform::Oci, IsolationMode::Sandboxed, None),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some("oci-default"),
                ),
                RuntimeSupportContract::new(
                    ExecutionPlatform::Oci,
                    IsolationMode::Sandboxed,
                    Some("nono-default"),
                ),
                microvm,
            ]
            .into_iter()
            .map(|contract| {
                let sandboxed = contract.isolation_mode == IsolationMode::Sandboxed;
                contract.with_features(
                    features
                        .iter()
                        .cloned()
                        .chain(sandboxed.then(|| "sandbox-policy".to_owned())),
                )
            }),
        )
    }

    /// Forwards lifecycle watch requests to the wrapped backend.
    async fn watch_runtime_events(&self, events: RuntimeEvents) -> RuntimeResult<()> {
        self.inner.watch_runtime_events(events).await
    }
}

/// Submits one durable agent session with an optional initial input and sandbox profile.
async fn submit_agent_session(
    client: &agents::Client,
    name: &str,
    initial_input: Option<&str>,
    isolation_profile: Option<&str>,
) -> Result<Uuid, capnp::Error> {
    submit_agent_session_with_options(
        client,
        name,
        AgentSessionSubmitOptions {
            initial_input,
            isolation_profile,
            workspace_directory: None,
            allow_network: false,
            allow_write: false,
            admission_mode: None,
            cpu_millis: None,
            memory_bytes: None,
            deployment_policy: None,
        },
    )
    .await
}

/// Submits one durable agent session using explicit sandbox policy options.
async fn submit_agent_session_with_options(
    client: &agents::Client,
    name: &str,
    options: AgentSessionSubmitOptions<'_>,
) -> Result<Uuid, capnp::Error> {
    let mut request = client.submit_request();
    if options.initial_input.is_some() {
        request.get().set_run_id(Uuid::new_v4().as_bytes());
    }

    {
        let mut builder = request.get().init_session();
        builder.set_id(Uuid::new_v4().as_bytes());
        builder.set_name(name);
        builder.set_image("ghcr.io/mantissa/demo-agent:latest");
        builder.set_tty(false);
        builder.set_cpu_millis(options.cpu_millis.unwrap_or(250));
        builder.set_memory_bytes(options.memory_bytes.unwrap_or(128 * 1024 * 1024));
        builder.set_gpu_count(0);
        builder.set_isolation_profile(options.isolation_profile.unwrap_or_default());
        builder.set_pending_input(options.initial_input.unwrap_or_default());
        builder.reborrow().init_command(0);
        builder.reborrow().init_env(0);
        builder.reborrow().init_secret_files(0);
        builder.reborrow().init_volumes(0);
        builder.reborrow().init_networks(0);
        builder.reborrow().init_events(0);
        builder.reborrow().init_pre_stop_command(0);
        if let Some(mode) = options.admission_mode {
            let proto_mode = match mode {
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

        let mut workspace = builder.reborrow().init_workspace();
        workspace.reborrow().init_mount();
        workspace.set_working_directory(options.workspace_directory.unwrap_or_default());
        workspace.set_persistent(false);

        let mut tools = builder.reborrow().init_tools();
        tools.reborrow().init_allowed_tools(0);
        tools.set_allow_network(options.allow_network);
        tools.set_allow_pty(false);
        tools.set_allow_write(options.allow_write);

        let mut checkpoint = builder.reborrow().init_checkpoint();
        checkpoint.set_enabled(false);
        checkpoint.set_interval_secs(0);
        checkpoint.reborrow().init_mount();

        let mut interaction = builder.reborrow().init_interaction();
        interaction.set_require_user_input_between_runs(true);
        interaction.set_max_turns_per_run(1);
        interaction.set_idle_timeout_secs(0);

        if let Some(policy) = options.deployment_policy {
            let mut deployment = builder.reborrow().init_deployment_policy();
            deployment.set_progress_deadline_secs(policy.progress_deadline_secs);
            deployment.set_healthy_deadline_secs(policy.healthy_deadline_secs);
            deployment.set_min_healthy_secs(policy.min_healthy_secs);
        }
    }

    let response = request.send().promise.await?;
    read_uuid(response.get()?.get_session_id()?)
}

/// Waits until one runtime create request has been recorded and returns it.
async fn wait_for_runtime_create_request(
    backend: &RecordingRuntimeBackend,
) -> RuntimeCreateRequest {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(request) = backend.last_create_request().await {
            return request;
        }

        assert!(
            tokio::time::Instant::now() <= deadline,
            "agent run did not reach runtime create in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Observe the intended turn before attempting a mutation that could race another client.
async fn current_session(
    client: &agents::Client,
    session_id: Uuid,
) -> Result<AgentSessionSnapshot, capnp::Error> {
    let mut request = client.inspect_request();
    request.get().set_session_id(session_id.as_bytes());
    request
        .get()
        .set_inspection(mantissa_protocol::agents::AgentInspection::Current);
    let response = request.send().promise.await?;

    session_snapshot(response.get()?.get_session()?)
}

/// Queues one operator input on an existing agent session.
async fn submit_agent_input(
    client: &agents::Client,
    session_id: Uuid,
    input: &str,
) -> Result<(), capnp::Error> {
    let version = current_session(client, session_id).await?.version;
    submit_turn(client, session_id, Uuid::new_v4(), version, input).await
}

/// Keep the caller's identifiers and version unchanged when simulating a lost reply.
async fn submit_turn(
    client: &agents::Client,
    session_id: Uuid,
    run_id: Uuid,
    version: u64,
    input: &str,
) -> Result<(), capnp::Error> {
    let mut request = client.submit_input_request();
    {
        let mut builder = request.get();
        builder.set_session_id(session_id.as_bytes());
        builder.set_input(input);
        builder.set_run_id(run_id.as_bytes());
        builder.set_expected_version(version);
    }

    let response = request.send().promise.await?;
    assert_eq!(read_uuid(response.get()?.get_run_id()?)?, run_id);
    Ok(())
}

/// Requests cancellation for one active or queued agent session.
async fn cancel_agent_session(
    client: &agents::Client,
    session_id: Uuid,
) -> Result<(), capnp::Error> {
    let mut request = client.cancel_request();
    if let Some(id) = current_session(client, session_id).await?.active_run_id {
        request.get().set_expected_run_id(id.as_bytes());
    }

    request.get().set_session_id(session_id.as_bytes());
    request.send().promise.await?;
    Ok(())
}

/// Requests closure for one agent session.
async fn close_agent_session(
    client: &agents::Client,
    session_id: Uuid,
) -> Result<(), capnp::Error> {
    let mut request = client.close_request();
    if let Some(id) = current_session(client, session_id).await?.active_run_id {
        request.get().set_expected_run_id(id.as_bytes());
    }

    request.get().set_session_id(session_id.as_bytes());
    request.send().promise.await?;
    Ok(())
}

/// Deletes one previously closed agent session.
async fn delete_agent_session(
    client: &agents::Client,
    session_id: Uuid,
) -> Result<(), capnp::Error> {
    let mut request = client.delete_request();
    request.get().set_session_id(session_id.as_bytes());
    request.send().promise.await?;
    Ok(())
}

/// Lists the current replicated agent sessions exposed by the agents capability.
async fn list_sessions(client: &agents::Client) -> Result<Vec<AgentSessionSnapshot>, capnp::Error> {
    let response = client.list_sessions_request().send().promise.await?;
    let sessions = response.get()?.get_sessions()?;
    sessions.iter().map(session_snapshot).collect()
}

/// Read the same fields for single-session and cluster-wide assertions.
fn session_snapshot(
    reader: mantissa_protocol::agents::agent_session_spec::Reader<'_>,
) -> Result<AgentSessionSnapshot, capnp::Error> {
    Ok(AgentSessionSnapshot {
        id: read_uuid(reader.get_id()?)?,
        version: reader.get_phase_version(),
        bound_node_id: read_optional_uuid(reader.get_bound_node_id()?),
        status: reader.get_status()?,
        status_detail: read_optional_text(reader.get_status_detail()?.to_str()?),
        active_run_id: read_optional_uuid(reader.get_active_run_id()?),
        last_run_id: read_optional_uuid(reader.get_last_run_id()?),
    })
}

/// Lists the current replicated agent runs, optionally filtered by one owning session.
async fn list_runs(
    client: &agents::Client,
    session_id: Option<Uuid>,
) -> Result<Vec<AgentRunSnapshot>, capnp::Error> {
    let mut request = client.list_runs_request();
    match session_id {
        Some(session_id) => request.get().set_session_id(session_id.as_bytes()),
        None => request.get().set_session_id(&[]),
    }

    let response = request.send().promise.await?;
    let runs = response.get()?.get_runs()?;
    let mut snapshots = Vec::with_capacity(runs.len() as usize);
    for reader in runs.iter() {
        snapshots.push(AgentRunSnapshot {
            id: read_uuid(reader.get_id()?)?,
            status: reader.get_status()?,
            status_detail: read_optional_text(reader.get_status_detail()?.to_str()?),
            workload_id: read_optional_uuid(reader.get_workload_id()?),
            exit_code: reader.get_has_exit_code().then_some(reader.get_exit_code()),
        });
    }
    Ok(snapshots)
}

/// Waits until the selected session exposes one active run with a bound workload.
async fn wait_for_active_run(client: &agents::Client, session_id: Uuid) -> (Uuid, Uuid) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let sessions = list_sessions(client).await.expect("list agent sessions");
        let runs = list_runs(client, Some(session_id))
            .await
            .expect("list agent runs");

        if let Some(session) = sessions
            .into_iter()
            .find(|session| session.id == session_id)
            && let Some(run_id) = session.active_run_id
            && let Some(workload_id) = runs
                .into_iter()
                .find(|run| run.id == run_id)
                .and_then(|run| run.workload_id)
        {
            return (run_id, workload_id);
        }

        assert!(
            tokio::time::Instant::now() <= deadline,
            "agent session {session_id} did not start a sandbox run in time"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Marks one persisted workload as exited so the agent controller can observe completion.
async fn mark_workload_exited(node: &TestNode, workload_id: Uuid, exit_code: i32) {
    mark_workload_phase(node, workload_id, WorkloadPhase::Exited(exit_code)).await;
}

/// Marks one persisted workload with an arbitrary phase so the agent controller can observe it.
async fn mark_workload_phase(node: &TestNode, workload_id: Uuid, phase: WorkloadPhase) {
    mark_workload_phase_with_created_at(node, workload_id, phase, Utc::now()).await;
}

/// Marks one persisted workload with a phase and creation anchor for deadline tests.
async fn mark_workload_phase_with_created_at(
    node: &TestNode,
    workload_id: Uuid,
    phase: WorkloadPhase,
    created_at: chrono::DateTime<Utc>,
) {
    let mut task = node
        .node
        .controllers
        .workloads
        .inspect_workload(workload_id)
        .await
        .expect("inspect agent workload");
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
        .expect("persist exited agent workload state");
}

/// Rebuilds one workload-store value from the current task spec so tests can inject state transitions.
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

/// Decodes one optional text field from the public agents schema.
fn read_optional_text(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}
