use super::support::*;
use crate::common;
use mantissa::services::types::derive_service_replica_id;

local_test!(services_stop_drains_stale_tasks_and_slots, {
    let _guard = RuntimeBackendOverrideGuard::install_default();
    let node = TestNode::new().await;

    let service_name = "stop-drain";
    let task_templates = vec![demo_backend_task_template("backend", 1)];
    let service_id = node
        .node
        .controllers
        .services
        .submit_deployment(Uuid::new_v4(), service_name, service_name, task_templates)
        .await
        .expect("submit deployment");

    assert!(
        wait_for_service_status(
            &node.node.controllers.services,
            service_id,
            ServiceStatus::Running
        )
        .await,
        "service should reach running state before stop"
    );
    assert!(
        wait_for_service_task_count_all(
            std::slice::from_ref(&node),
            service_name,
            1,
            Duration::from_secs(8)
        )
        .await,
        "deployment should converge to one active task"
    );

    let running_spec = node
        .node
        .controllers
        .services
        .registry()
        .get(service_id)
        .expect("load running service")
        .expect("running service spec present");
    let task_id = running_spec
        .assigned_replica_id(0)
        .expect("running service should expose one task id");
    let original_task = node
        .node
        .controllers
        .workloads
        .inspect_workload(task_id)
        .await
        .expect("inspect running task");

    node.node
        .controllers
        .services
        .submit_stop(service_id)
        .await
        .expect("submit stop");

    assert!(
        wait_for_service_status(
            &node.node.controllers.services,
            service_id,
            ServiceStatus::Stopped
        )
        .await,
        "service should transition to stopped"
    );
    assert!(
        wait_for_service_task_count_all(
            std::slice::from_ref(&node),
            service_name,
            0,
            Duration::from_secs(10)
        )
        .await,
        "stop should drain all active tasks"
    );
    assert!(
        wait_for_reserved_slots(&node, 0, Duration::from_secs(10)).await,
        "stop should release local scheduler reservations"
    );

    let mut stale = original_task.clone();
    stale.state = WorkloadPhase::Running;
    stale.updated_at = Utc::now().to_rfc3339();

    node.node
        .stores
        .workloads
        .upsert(&UuidKey::from(stale.id), task_spec_to_value(&stale).into())
        .await
        .expect("inject stale running task value");

    let snapshot = node
        .node
        .controllers
        .scheduler
        .snapshot()
        .await
        .expect("read scheduler snapshot")
        .expect("scheduler snapshot should be present");
    if !stale.slot_ids.is_empty() {
        let intents: Vec<SlotReservationRequest> = stale
            .slot_ids
            .iter()
            .map(|slot_id| SlotReservationRequest {
                slot_id: *slot_id,
                owner: node.id(),
                task_id: Some(stale.id),
                group_id: None,
            })
            .collect();
        let _ = node
            .node
            .controllers
            .scheduler
            .reserve_resources(snapshot.version, intents, Vec::new())
            .await;
    }

    assert!(
        wait_for_service_task_count_all(
            std::slice::from_ref(&node),
            service_name,
            0,
            Duration::from_secs(12)
        )
        .await,
        "inactive service reconciliation should remove stale task resurrection"
    );
    assert!(
        wait_for_reserved_slots(&node, 0, Duration::from_secs(12)).await,
        "inactive service reconciliation should release stale slot reservations"
    );

    let mut stale_stopping = original_task.clone();
    stale_stopping.state = WorkloadPhase::Stopping;
    stale_stopping.slot_ids.clear();
    stale_stopping.slot_id = None;
    stale_stopping.cpu_millis = 0;
    stale_stopping.memory_bytes = 0;
    stale_stopping.updated_at = Utc::now().to_rfc3339();

    node.node
        .stores
        .workloads
        .upsert(
            &UuidKey::from(stale_stopping.id),
            task_spec_to_value(&stale_stopping).into(),
        )
        .await
        .expect("inject stale stopping task value");

    assert!(
        wait_for_service_task_count_all(
            std::slice::from_ref(&node),
            service_name,
            0,
            Duration::from_secs(12)
        )
        .await,
        "inactive service reconciliation should remove stale stopping task rows"
    );
});

local_test!(
    services_stop_preserves_a_backend_from_the_next_generation,
    {
        let _guard = RuntimeBackendOverrideGuard::install_default();
        let node = TestNode::new().await;
        let services = &node.node.controllers.services;
        let workloads = &node.node.controllers.workloads;

        let name = "restart-with-early-backend";
        let backend = demo_backend_task_template("backend", 1);
        let mut frontend = demo_backend_task_template("frontend", 1);
        frontend.depends_on.push(backend.name.clone());
        let mut stopped = ServiceSpecValue::new(
            Uuid::new_v4(),
            name,
            name,
            vec![backend.clone(), frontend],
            Vec::new(),
        );
        let service_id = stopped.id;
        let mut restarted = stopped.clone();
        restarted.start_new_generation();

        let backend_assignment = |epoch| {
            let id = derive_service_replica_id(service_id, epoch, &backend.name, 1);
            let request = backend.replica_start_request(name, epoch, 1, id, Some(node.id()));
            (id, request)
        };
        let (old_id, old_request) = backend_assignment(stopped.service_epoch);
        let (new_id, new_request) = backend_assignment(restarted.service_epoch);

        // The backend assignment and the service update travel separately. Deliver
        // the assignment first so the worker sees both backends when it handles the stop.
        workloads
            .start_workloads_batch(vec![old_request, new_request])
            .await
            .expect("start both backend generations on the worker");
        stopped.set_replica_ids(vec![old_id]);
        stopped.set_status(ServiceStatus::Stopped);
        services
            .registry()
            .upsert(stopped)
            .await
            .expect("deliver the stop");

        let old_backend_removed = wait_until(
            Duration::from_secs(8),
            Duration::from_millis(50),
            || async {
                workloads
                    .workload_phase_snapshot(&[old_id])
                    .await
                    .expect("read old backend phase")
                    == [(old_id, None)]
            },
        )
        .await;
        assert!(
            old_backend_removed,
            "the stop should remove the old backend"
        );
        let new_backend = workloads
            .inspect_workload(new_id)
            .await
            .expect("the next generation's backend should survive the stop");
        assert_eq!(
            new_backend.state,
            WorkloadPhase::Running,
            "the previous generation's stop should leave the new backend running"
        );

        restarted.set_replica_ids(vec![new_id]);
        restarted.set_status(ServiceStatus::Deploying);
        services
            .registry()
            .upsert(restarted)
            .await
            .expect("deliver the restarted service");
        assert!(
            wait_for_service_status(services, service_id, ServiceStatus::Running).await,
            "the frontend should start once its backend is ready"
        );
        let serving_backend = workloads
            .inspect_workload(new_id)
            .await
            .expect("inspect the backend serving the restarted deployment");
        assert_eq!(
            serving_backend.created_at, new_backend.created_at,
            "the restarted service should keep the backend that arrived early"
        );
    }
);

local_test!(
    services_restart_converges_when_a_worker_misses_the_new_manifest,
    {
        // The worker coordinates its own backend. Its launch reply can reach the owner
        // before the workload store on the owner contains the backend row.
        let _sharding = ConfigOverrideGuard::service_sharding(1, 1, 2, 2);

        // Keep service gossip queued so only anti-entropy can bring the new manifest to the worker.
        let config = ClusterConfig {
            gossip_tick_ms: Some(3_600_000),
            sync_tick_ms: Some(100),
            ..ClusterConfig::default()
        };
        let owner = TestNode::new_inproc_with_config(config.clone()).await;
        let worker_runtime = Arc::new(InMemoryRuntimeBackend::default());
        let worker = {
            let _guard = RuntimeBackendOverrideGuard::install(worker_runtime.clone());
            TestNode::new_inproc_with_config(config).await
        };
        worker
            .join(&owner)
            .await
            .expect("join the deployment owner");
        let cluster = [owner, worker];
        let [owner, worker] = &cluster;
        let timeout = Duration::from_secs(20);
        TestNode::wait_cluster_ready_all(&cluster, 2, timeout)
            .await
            .expect("both nodes should be ready");

        let restart_epoch = 1;
        let name = service_name_owned_by(
            "restart-after-missed-manifest",
            restart_epoch,
            owner.id(),
            &[owner.id(), worker.id()],
        );
        let mut backend = demo_backend_task_template("backend", 1);
        backend.execution.placement.constraints.push(
            PlacementConstraint::eq(PlacementConstraintSelector::NodeId, worker.id().to_string())
                .expect("pin the backend to the worker"),
        );
        let mut frontend = demo_backend_task_template("frontend", 1);
        frontend.depends_on.push(backend.name.clone());
        let templates = vec![backend, frontend];

        let services = &owner.node.controllers.services;
        let first_manifest = Uuid::new_v4();
        let service_id = services
            .submit_deployment(first_manifest, &name, &name, templates.clone())
            .await
            .expect("deploy the original service");
        assert!(
            wait_for_service_status_all(&cluster, service_id, ServiceStatus::Running, timeout)
                .await,
            "both nodes should see the original deployment running"
        );

        services
            .submit_stop(service_id)
            .await
            .expect("stop the original service");
        assert!(
            wait_for_service_status_all(&cluster, service_id, ServiceStatus::Stopped, timeout)
                .await,
            "both nodes should observe the stop before the restart"
        );

        // Hold both pulls across the restart. The worker misses the new manifest and
        // the owner misses the new backend row, while the launch RPC can still complete.
        let owner_topology = &owner.node.controllers.topology;
        let worker_topology = &worker.node.controllers.topology;
        owner_topology.stop_periodic_sync();
        worker_topology.stop_periodic_sync();
        let new_manifest = Uuid::new_v4();
        services
            .submit_deployment(new_manifest, &name, &name, templates)
            .await
            .expect("restart the service with a fresh manifest ID");

        let backend_id = derive_service_replica_id(service_id, restart_epoch, "backend", 1);
        assert!(
            wait_for_task_state(
                &worker.node.controllers.workloads,
                backend_id,
                WorkloadPhase::Running,
                timeout
            )
            .await,
            "the worker should start the new backend before learning about the restart"
        );
        let early_backend = worker_runtime
            .inspect_instance(&format!("mantissa-{backend_id}"))
            .await
            .expect("inspect the early backend on the worker");

        assert!(
            wait_for_service_status_detail_any(services, service_id, &["0/1 replicas running"])
                .await,
            "the owner should wait for the assigned backend to appear in its workload store"
        );
        assert!(
            owner
                .node
                .stores
                .workloads
                .get_snapshot(&backend_id.into())
                .expect("read the backend row on the owner")
                .is_none(),
            "the backend row must still be missing on the owner"
        );

        let frontend_id = derive_service_replica_id(service_id, restart_epoch, "frontend", 1);
        for node in &cluster {
            assert!(
                node.node
                    .stores
                    .workloads
                    .get_snapshot(&frontend_id.into())
                    .expect("read the frontend row")
                    .is_none(),
                "the frontend must wait for the backend"
            );
        }

        // Let the owner pull the running backend. The worker will receive the manifest
        // separately, after the owner has launched the frontend.
        owner_topology.ensure_periodic_sync();
        assert!(
            wait_for_service_status(services, service_id, ServiceStatus::Running).await,
            "the owner should bring up the dependent frontend while the worker still sees the stop"
        );

        let stopped = worker
            .node
            .registries
            .services
            .get(service_id)
            .expect("read the worker's service")
            .expect("the stopped service should exist");
        assert_eq!(
            (stopped.manifest_id, stopped.status()),
            (first_manifest, ServiceStatus::Stopped),
            "the worker must have missed the restart"
        );

        let running = services
            .registry()
            .get(service_id)
            .expect("read the owner's service")
            .expect("the restarted service should exist");
        assert_eq!(
            running.manifest_id, new_manifest,
            "the owner should have accepted the new manifest"
        );
        assert!(
            running.has_assigned_replica_id(backend_id),
            "the owner should still assign the backend that arrived early"
        );

        worker_topology.periodic_sync_tick().await;
        assert!(
            wait_for_service_spec_all(&cluster, service_id, &running, timeout).await,
            "one anti-entropy pull should bring both nodes to the same running manifest and assignments"
        );
        assert_eq!(
            worker
                .node
                .stores
                .services
                .root_hex()
                .await
                .expect("read the worker's service root"),
            owner
                .node
                .stores
                .services
                .root_hex()
                .await
                .expect("read the owner's service root"),
            "both service stores should have the same MST root after the pull"
        );

        let surviving_backend = worker_runtime
            .inspect_instance(&early_backend.id)
            .await
            .expect("the original runtime instance should survive convergence");
        assert_eq!(
            surviving_backend.state.running,
            Some(true),
            "the original backend should still be running"
        );
    }
);

local_test!(
    services_deploy_from_stopped_bootstraps_without_stale_assignments,
    {
        let _guard = RuntimeBackendOverrideGuard::install_default();
        let node = TestNode::new().await;

        let service_name = "deploy-from-stopped";
        let manifest_name = "deploy-from-stopped";
        let task_templates = vec![demo_backend_task_template("backend", 2)];
        let service_id = node
            .node
            .controllers
            .services
            .submit_deployment(
                Uuid::new_v4(),
                manifest_name,
                service_name,
                task_templates.clone(),
            )
            .await
            .expect("submit baseline deployment");

        assert!(
            wait_for_service_status(
                &node.node.controllers.services,
                service_id,
                ServiceStatus::Running
            )
            .await,
            "service should reach running state before stop"
        );

        let baseline = node
            .node
            .controllers
            .services
            .registry()
            .get(service_id)
            .expect("load running service")
            .expect("running service present");
        assert_eq!(
            baseline.assigned_replica_count(),
            2,
            "baseline deployment should allocate both replicas"
        );

        node.node
            .controllers
            .services
            .submit_stop(service_id)
            .await
            .expect("submit stop");

        assert!(
            wait_for_service_status(
                &node.node.controllers.services,
                service_id,
                ServiceStatus::Stopped
            )
            .await,
            "service should transition to stopped before bootstrap deploy"
        );

        let redeploy_manifest_id = Uuid::new_v4();
        let mut redeploy_templates = task_templates;
        redeploy_templates[0].execution.image = "hashicorp/http-echo:0.2.3".to_string();
        node.node
            .controllers
            .services
            .submit_deployment(
                redeploy_manifest_id,
                manifest_name,
                service_name,
                redeploy_templates,
            )
            .await
            .expect("submit deployment from stopped state");

        assert!(
            wait_for_service_status(
                &node.node.controllers.services,
                service_id,
                ServiceStatus::Running
            )
            .await,
            "deploying from stopped should recover to running"
        );

        let redeployed = node
            .node
            .controllers
            .services
            .registry()
            .get(service_id)
            .expect("load redeployed service")
            .expect("redeployed service present");
        assert_eq!(
            redeployed.manifest_id, redeploy_manifest_id,
            "deploying from stopped should activate the new manifest generation"
        );
        assert_eq!(
            redeployed.assigned_replica_count(),
            2,
            "deploying from stopped should repopulate assignments for all replicas"
        );
    }
);

local_test!(services_stop_propagates_and_drains_three_nodes, {
    let _guard = RuntimeBackendOverrideGuard::install_default();

    let cfg = ClusterConfig {
        sync_tick_ms: Some(100),
        gossip_tick_ms: Some(100),
        gossip_fanout: Some(2),
        ..ClusterConfig::default()
    };
    let cluster = TestNode::new_cluster_inproc_with_config(3, cfg)
        .await
        .expect("cluster should start");
    TestNode::assert_cluster_size_all(&cluster, 3, "cluster should stabilise to three nodes").await;

    let service_name = "stop-propagation-three-nodes";
    let task_templates = vec![demo_backend_task_template("backend", 3)];
    let service_id = cluster[0]
        .node
        .controllers
        .services
        .submit_deployment(Uuid::new_v4(), service_name, service_name, task_templates)
        .await
        .expect("submit deployment");

    assert!(
        wait_for_service_status(
            &cluster[0].node.controllers.services,
            service_id,
            ServiceStatus::Running
        )
        .await,
        "anchor should observe running status before stop"
    );

    // Ensure replicas are distributed so stop propagation exercises remote nodes as well.
    let distribution_deadline = Instant::now() + Duration::from_secs(12);
    let mut distributed = false;
    while Instant::now() < distribution_deadline {
        let mut all_have_local_replica = true;
        for node in &cluster {
            let local_count = list_local_active_service_tasks(
                &node.node.controllers.workloads,
                service_name,
                node.id(),
            )
            .await
            .len();
            if local_count == 0 {
                all_have_local_replica = false;
                break;
            }
        }

        if all_have_local_replica {
            distributed = true;
            break;
        }

        sleep(Duration::from_millis(100)).await;
    }
    assert!(
        distributed,
        "deployment should place at least one local replica on every node before stop"
    );

    cluster[0]
        .node
        .controllers
        .services
        .submit_stop(service_id)
        .await
        .expect("submit stop");

    for node in &cluster {
        assert!(
            wait_for_service_status(
                &node.node.controllers.services,
                service_id,
                ServiceStatus::Stopped
            )
            .await,
            "node {} should observe stopped status",
            node.id()
        );
    }

    for node in &cluster {
        let local_drain_deadline = Instant::now() + Duration::from_secs(12);
        let mut local_drained = false;
        while Instant::now() < local_drain_deadline {
            let local_count = list_local_active_service_tasks(
                &node.node.controllers.workloads,
                service_name,
                node.id(),
            )
            .await
            .len();
            if local_count == 0 {
                local_drained = true;
                break;
            }
            sleep(Duration::from_millis(100)).await;
        }
        assert!(
            local_drained,
            "node {} should drain locally owned service tasks after stop",
            node.id()
        );

        assert!(
            wait_for_reserved_slots(node, 0, Duration::from_secs(12)).await,
            "node {} should release all reserved slots after stop",
            node.id()
        );
    }
});

struct RunningServicePair {
    cluster: [TestNode; 2],
    runtime: Arc<InMemoryRuntimeBackend>,
    name: String,
    backend: TaskTemplateSpecValue,
    first_manifest: Uuid,
    service_id: Uuid,
}

/// Deploys one backend and pauses anti-entropy after both nodes see it running.
/// The tests can then control which service versions each node observes.
async fn running_service_pair(prefix: &str) -> RunningServicePair {
    let config = ClusterConfig {
        sync_tick_ms: Some(100),
        gossip_tick_ms: Some(3_600_000),
        ..ClusterConfig::default()
    };
    let runtime = Arc::new(InMemoryRuntimeBackend::default());
    let owner = {
        let _guard = RuntimeBackendOverrideGuard::install(runtime.clone());
        TestNode::new_inproc_with_config(config.clone()).await
    };
    let peer = TestNode::new_inproc_with_config(config).await;
    peer.join(&owner).await.expect("join the deployment owner");
    let cluster = [owner, peer];
    let [owner, peer] = &cluster;
    let timeout = Duration::from_secs(20);
    TestNode::wait_cluster_ready_all(&cluster, 2, timeout)
        .await
        .expect("both nodes should be ready");

    let name = service_name_owned_by(prefix, 1, owner.id(), &[owner.id(), peer.id()]);
    let mut backend = demo_backend_task_template("backend", 1);
    backend.execution.placement.constraints.push(
        PlacementConstraint::eq(PlacementConstraintSelector::NodeId, owner.id().to_string())
            .expect("pin the backend to the node whose runtime we inspect"),
    );
    let first_manifest = Uuid::new_v4();
    let services = &owner.node.controllers.services;
    let service_id = services
        .submit_deployment(first_manifest, &name, &name, vec![backend.clone()])
        .await
        .expect("deploy the original service");
    assert!(
        wait_for_service_status_all(&cluster, service_id, ServiceStatus::Running, timeout).await,
        "both nodes should see the original backend running"
    );
    for node in &cluster {
        node.node.controllers.topology.stop_periodic_sync();
    }

    RunningServicePair {
        cluster,
        runtime,
        name,
        backend,
        first_manifest,
        service_id,
    }
}

/// Checks the service decision on both nodes and the resources on the node running the backend.
async fn assert_stop_converged(
    cluster: &[TestNode; 2],
    runtime: &InMemoryRuntimeBackend,
    service_id: Uuid,
    stopped_manifest: Uuid,
    instance_id: &str,
) {
    for node in cluster {
        node.node.controllers.topology.periodic_sync_tick().await;
    }

    let [owner, peer] = cluster;
    assert_eq!(
        owner
            .node
            .stores
            .services
            .root_hex()
            .await
            .expect("read the owner's service root"),
        peer.node
            .stores
            .services
            .root_hex()
            .await
            .expect("read the peer's service root"),
        "the service registers should agree after anti-entropy"
    );
    for node in cluster {
        let resolved = node
            .node
            .registries
            .services
            .get(service_id)
            .expect("read the service after anti-entropy")
            .expect("the stopped service should remain in the registry");
        assert_eq!(
            (resolved.manifest_id, resolved.status()),
            (stopped_manifest, ServiceStatus::Stopped),
            "node {} should honor the operator's stop",
            node.id()
        );
    }

    let timeout = Duration::from_secs(20);
    assert!(
        wait_until(timeout, Duration::from_millis(100), || async {
            matches!(
                runtime.inspect_instance(instance_id).await,
                Err(RuntimeError::NotFound(_))
            )
        })
        .await,
        "the stopped backend should disappear from the runtime without another stop request"
    );
    assert!(
        wait_for_reserved_slots(owner, 0, timeout).await,
        "stopping the backend should release its reserved slots"
    );
}

local_test!(services_winning_stop_drains_a_concurrent_restart, {
    let RunningServicePair {
        cluster,
        runtime,
        name,
        backend,
        first_manifest,
        service_id,
    } = running_service_pair("concurrent-stop").await;
    let [owner, peer] = &cluster;
    let services = &owner.node.controllers.services;

    services
        .submit_stop(service_id)
        .await
        .expect("stop the service on its owner");
    assert!(wait_for_service_status(services, service_id, ServiceStatus::Stopped).await);
    services
        .submit_deployment(Uuid::new_v4(), &name, &name, vec![backend.clone()])
        .await
        .expect("restart on the owner while the peer still sees the first deployment");
    assert!(wait_for_service_status(services, service_id, ServiceStatus::Running).await);
    let restarted_task = derive_service_replica_id(service_id, 1, "backend", 1);
    let instance = runtime
        .inspect_instance(&format!("mantissa-{restarted_task}"))
        .await
        .expect("find the restarted backend on its owner");
    assert_eq!(instance.state.running, Some(true));

    let peer_services = &peer.node.controllers.services;
    let original = peer_services
        .registry()
        .get(service_id)
        .expect("read the service on the peer")
        .expect("the peer should still have the original deployment");
    assert_eq!(
        (original.manifest_id, original.status()),
        (first_manifest, ServiceStatus::Running)
    );
    peer_services
        .submit_stop(service_id)
        .await
        .expect("stop the original deployment on the peer");
    assert!(wait_for_service_status(peer_services, service_id, ServiceStatus::Stopped).await);

    assert_stop_converged(&cluster, &runtime, service_id, first_manifest, &instance.id).await;

    let timeout = Duration::from_secs(20);
    for node in &cluster {
        node.node.controllers.topology.ensure_periodic_sync();
    }
    services
        .submit_deployment(Uuid::new_v4(), &name, &name, vec![backend])
        .await
        .expect("restart after both nodes have seen the winning stop");
    assert!(
        wait_for_service_status_all(&cluster, service_id, ServiceStatus::Running, timeout).await,
        "an explicit restart should run on the converged cluster"
    );
    let fresh_task = derive_service_replica_id(service_id, 2, "backend", 1);
    let fresh = runtime
        .inspect_instance(&format!("mantissa-{fresh_task}"))
        .await
        .expect("find the fresh backend after convergence");
    assert_eq!(fresh.state.running, Some(true));
});

local_test!(
    services_operator_stop_survives_a_concurrent_automatic_rollback,
    {
        let RunningServicePair {
            cluster,
            runtime,
            name,
            mut backend,
            first_manifest,
            service_id,
        } = running_service_pair("stop-during-rollback").await;
        let [owner, peer] = &cluster;
        let services = &owner.node.controllers.services;
        let peer_services = &peer.node.controllers.services;

        // Only the owner pulls the replacement. Its CPU request exceeds the available capacity,
        // so the owner restores the original backend while the peer still sees a deployment.
        let replacement = Uuid::new_v4();
        backend.execution.cpu_millis = 500_000;
        peer_services
            .submit_deployment(replacement, &name, &name, vec![backend])
            .await
            .expect("submit the replacement on the peer");
        owner.node.controllers.topology.periodic_sync_tick().await;

        let timeout = Duration::from_secs(20);
        assert!(
            wait_until(timeout, Duration::from_millis(100), || async {
                let spec = services
                    .registry()
                    .get(service_id)
                    .expect("read the service during rollback")
                    .expect("the original service should still exist");
                spec.manifest_id == first_manifest
                    && spec.status() == ServiceStatus::Running
                    && spec.rollout.failed_steps > 0
            })
            .await,
            "the owner should roll back to the original running backend"
        );
        let task_id = derive_service_replica_id(service_id, 0, "backend", 1);
        let restored = runtime
            .inspect_instance(&format!("mantissa-{task_id}"))
            .await
            .expect("find the restored backend in the runtime");
        assert_eq!(restored.state.running, Some(true));

        let proposal = peer_services
            .registry()
            .get(service_id)
            .expect("read the deployment on the peer")
            .expect("the peer should still have its submitted deployment");
        assert_eq!(
            (proposal.manifest_id, proposal.status()),
            (replacement, ServiceStatus::Deploying)
        );
        remove_service_via_rpc(&peer.node.clients.cluster.services, service_id).await;
        let stopped = peer_services
            .registry()
            .get(service_id)
            .expect("read the acknowledged stop")
            .expect("stopping retains the service row");
        assert_eq!(
            stopped.status(),
            ServiceStatus::Stopped,
            "the RPC must commit the stop before acknowledging it"
        );

        assert_stop_converged(&cluster, &runtime, service_id, replacement, &restored.id).await;
    }
);
