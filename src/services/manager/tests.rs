use super::admission::*;
use super::placement::*;
use super::readiness::{ReadinessClass, classify_readiness_states};
use super::rollout::wait_rollout_task_running_with_state_fetcher;
use super::state::*;
use super::*;
use crate::network::types::{NetworkDriver, NetworkSpecDraft, NetworkSpecValue};
use crate::runtime::set::RuntimeSet;
use crate::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, new_in_memory_runtime_backend};
use crate::server::headless::{HeadlessConfig, HeadlessNode};
use crate::services::ownership::{
    DeploymentCoordinatorSelector, build_replica_slots, build_service_deployment_groups,
    compute_slot_targets, select_generation_owner, select_slot_owner, select_task_owner,
};
use crate::services::types::TaskTemplateNetworkRequirement;
use crate::store::replicated::networks::{
    open_network_address_store, open_network_attachment_store, open_network_peer_store,
    open_network_spec_store,
};
use crate::store::replicated::volumes::{
    open_replicated_volume_capacity_request_store, open_replicated_volume_group_status_store,
    open_replicated_volume_plan_store, open_volume_node_store, open_volume_spec_store,
};
use crate::volumes::types::{
    FilesystemOwnership, LocalVolumeSpec, ReplicatedVolumeSpec, VolumeAccessMode,
    VolumeBindingMode, VolumeDriver, VolumeReclaimPolicy, VolumeSpecDraft, VolumeSpecValue,
};
use crate::workload::model::{
    ExecutionPlatform, WorkloadAdmissionState, WorkloadOwner, WorkloadServiceMetadata,
    spec_to_value,
};
use crate::workload::types::{ExecutionSpec, ResolvedExecutionSpec};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tempfile::TempDir;

/// Starts a service controller with local stores and an in-memory workload runtime.
pub(super) async fn service_test_node() -> Box<HeadlessNode> {
    HeadlessNode::new_with_config(HeadlessConfig {
        runtime_set: Some(RuntimeSet::singleton(
            IN_MEMORY_RUNTIME_BACKEND_KIND,
            new_in_memory_runtime_backend(),
        )),
        ..HeadlessConfig::default()
    })
    .await
    .expect("start service controller")
}

/// A repair that waited for traffic readiness in the parent cannot claim a slot in the child.
#[tokio::test]
async fn split_rejects_delayed_service_slot_cutover() {
    use super::deployment::{ServiceSlotCutover, ServiceSlotCutoverRequest};
    use crate::cluster::{ClusterId, ClusterViewId};

    tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = service_test_node().await;
            let controller = &node.controllers.services;
            let parent_installation = controller.cluster_registry.cluster_view().installation();
            let parent = parent_installation.view;
            let child = ClusterViewId::new(ClusterId::from_uuid(Uuid::new_v4()), parent.epoch + 1);
            let previous = Uuid::new_v4();
            let replacement = Uuid::new_v4();
            let service = ServiceSpecValue::new(
                Uuid::new_v4(),
                "split-cutover",
                "split-cutover",
                vec![make_public_template("web", 0, None, None)],
                vec![previous],
            );
            controller
                .registry
                .upsert(service.clone())
                .await
                .expect("save original assignment");

            // Use the same replacement request throughout to isolate changes in the view.
            let cutover = |installation| ServiceSlotCutoverRequest {
                installation,
                service_id: service.id,
                manifest_id: service.manifest_id,
                template_name: "web",
                replica: 1,
                previous_task_id: previous,
                replacement_task_id: replacement,
            };
            let mut delayed = service.clone();
            delayed.set_replica_ids(vec![replacement]);
            delayed.phase_version += 1;
            let mut register = node
                .stores
                .services
                .get_reg(&service.id.into())
                .unwrap()
                .unwrap();
            register.write(Uuid::new_v4(), delayed);
            let bytes = mantissa_store::codec::encode_mvreg_row(&register).unwrap();
            let event = ServiceEvent::from_stored_register(service.id, &bytes).unwrap();

            let operation = Uuid::new_v4();
            node.stores
                .cluster_view
                .pause_split_view_writes(parent, operation)
                .expect("pause parent writes");

            // The saved pause blocks the replacement while the in-memory view is still the parent.
            let paused = controller
                .swap_service_slot_task_id_for_cutover(cutover(parent_installation))
                .await
                .expect("check paused cutover");
            assert_eq!(paused, ServiceSlotCutover::ViewChanged);

            // Install the child and deliver a cutover and gossip update that began in the parent.
            node.stores
                .cluster_view
                .install_cluster_transition(operation, child, &[parent], &HashSet::new())
                .expect("install child view");
            node.controllers
                .topology
                .install_cluster_view(child, HashSet::new());

            let stale = controller
                .swap_service_slot_task_id_for_cutover(cutover(parent_installation))
                .await
                .expect("check delayed cutover");
            assert_eq!(stale, ServiceSlotCutover::ViewChanged);

            controller
                .handle_event(parent, &event)
                .await
                .expect("discard a queued parent service update");

            // Neither parent update may replace the original assignment or advance its version.
            let saved = controller
                .registry
                .get(service.id)
                .expect("read assignment")
                .expect("service");
            assert_eq!(saved.assigned_replica_ids(), vec![previous]);
            assert_eq!(saved.phase_version, service.phase_version);

            // A merge can keep the destination view ID. The old repair still belongs to the previous installation.
            let before_merge = controller.cluster_registry.cluster_view().installation();
            node.stores
                .cluster_view
                .install_cluster_transition(Uuid::new_v4(), child, &[], &HashSet::new())
                .expect("save a merge that keeps the destination view ID");
            node.controllers
                .topology
                .install_cluster_view(child, HashSet::new());

            let stale = controller
                .swap_service_slot_task_id_for_cutover(cutover(before_merge))
                .await
                .expect("check a delayed cutover after merge");
            assert_eq!(stale, ServiceSlotCutover::ViewChanged);

            // A repair started after the merge can claim the same slot.
            let after_merge = controller.cluster_registry.cluster_view().installation();
            let accepted = controller
                .swap_service_slot_task_id_for_cutover(cutover(after_merge))
                .await
                .expect("save a child cutover");
            assert_eq!(accepted, ServiceSlotCutover::Applied);
            let saved = controller
                .registry
                .get(service.id)
                .expect("read replacement")
                .expect("service");
            assert_eq!(saved.assigned_replica_ids(), vec![replacement]);
        }))
        .await;
}

/// Identical periodic inputs skip full placement work until the bounded safety sweep.
#[test]
fn service_reconcile_scan_is_change_driven_and_bounded() {
    let started_at = Instant::now();
    let inputs = ServiceReconcileInputs {
        service_clock: 1,
        workload_clock: 2,
        peer_clock: 3,
        view_revision: 0,
        eligible_nodes: vec![Uuid::from_bytes([1; 16])],
    };
    let mut previous = None;

    // The first scan records its inputs so the next tick can skip unchanged work.
    assert_eq!(
        service_reconcile_scan_due(&mut previous, inputs.clone(), started_at, false),
        Some(ServiceReconcileScanReason::ChangedInputs)
    );
    assert_eq!(
        service_reconcile_scan_due(
            &mut previous,
            inputs.clone(),
            started_at + Duration::from_secs(1),
            false,
        ),
        None
    );

    // A workload write should trigger a scan without waiting for the periodic sweep.
    let mut changed = inputs.clone();
    changed.workload_clock += 1;
    assert_eq!(
        service_reconcile_scan_due(
            &mut previous,
            changed.clone(),
            started_at + Duration::from_secs(2),
            false,
        ),
        Some(ServiceReconcileScanReason::ChangedInputs)
    );

    // An explicit request and the safety timer can both run with unchanged inputs.
    assert_eq!(
        service_reconcile_scan_due(
            &mut previous,
            changed.clone(),
            started_at + Duration::from_secs(3),
            true,
        ),
        Some(ServiceReconcileScanReason::TimerOrRequest)
    );
    assert_eq!(
        service_reconcile_scan_due(
            &mut previous,
            changed,
            started_at + Duration::from_secs(SERVICE_RECONCILE_SAFETY_SWEEP_SECS + 3),
            false,
        ),
        Some(ServiceReconcileScanReason::TimerOrRequest)
    );
}

/// Queues a fresh service scan when workload changes arrive during a running pass.
#[test]
fn service_reconcile_retries_a_scan_skipped_while_busy() {
    use futures::FutureExt;

    let inflight = Arc::new(SyncMutex::new(HashMap::new()));
    let trigger = ServiceReconcileTrigger::new();
    let service = Uuid::new_v4();
    let changed = ServiceReconcileScanReason::ChangedInputs;
    let requested = ServiceReconcileScanReason::TimerOrRequest;
    let original = ServiceReconcileGuard::try_start(service, &inflight, &trigger, changed)
        .expect("start the first service pass");

    // New inputs during a pass request one follow-up after that pass releases the service.
    assert!(ServiceReconcileGuard::try_start(service, &inflight, &trigger, changed).is_none());
    assert!(trigger.wait_for_reconcile().now_or_never().is_none());

    drop(original);
    assert!(trigger.wait_for_reconcile().now_or_never().is_some());

    // A request arriving during the follow-up must not schedule another scan by itself.
    let follow_up = ServiceReconcileGuard::try_start(service, &inflight, &trigger, requested)
        .expect("start a fresh pass after the wake");
    assert!(ServiceReconcileGuard::try_start(service, &inflight, &trigger, requested).is_none());
    drop(follow_up);
    assert!(trigger.wait_for_reconcile().now_or_never().is_none());
}

/// Future cooldowns remain dormant and elapsed cooldowns wake reconciliation exactly once.
#[test]
fn elapsed_service_deadlines_are_consumed_once() {
    let now = Instant::now();
    let future_key = Uuid::from_bytes([1; 16]);
    let elapsed_key = Uuid::from_bytes([2; 16]);
    let mut deadlines = HashMap::from([
        (future_key, now + Duration::from_secs(60)),
        (elapsed_key, now - Duration::from_secs(1)),
    ]);

    assert!(consume_elapsed_deadlines(&mut deadlines, now));
    assert_eq!(
        deadlines,
        HashMap::from([(future_key, now + Duration::from_secs(60))])
    );
    assert!(!consume_elapsed_deadlines(&mut deadlines, now));
}

/// A cluster-view transition must defer new rollout adoption until the view is quiet.
#[tokio::test(flavor = "current_thread")]
async fn view_change_cancels_and_defers_generation_adoption() {
    let trigger = ServiceReconcileTrigger::with_view_change_quiet_period(Duration::from_secs(60));
    let mut execution = trigger
        .begin_generation_execution()
        .expect("initial stable view should allow generation execution");

    trigger.request_view_change_reconcile();
    assert!(trigger.begin_generation_execution().is_none());
    assert!(
        timeout(Duration::from_secs(1), execution.cancelled())
            .await
            .is_ok(),
        "view change should cancel the execution from the previous view"
    );
}

/// Builds one template with an optional public endpoint for deploy-admission tests.
pub(super) fn make_public_template(
    name: &str,
    network_count: usize,
    public_port: Option<u16>,
    public_protocol: Option<ServicePortProtocol>,
) -> TaskTemplateSpecValue {
    TaskTemplateSpecValue {
        name: name.to_string(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: ExecutionSpec {
            resolved_execution: None,
            sandbox_policy: None,
            image: "ghcr.io/demo/web:latest".to_string(),
            command: Vec::new(),
            tty: false,
            cpu_millis: 100,
            memory_bytes: 64 * 1024 * 1024,
            gpu: Default::default(),
            restart_policy: None,
            termination_grace_period_secs: None,
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: None,
            secret_files: Vec::new(),
            volumes: Vec::new(),
            networks: (0..network_count)
                .map(|idx| {
                    TaskTemplateNetworkRequirement::new(format!("net-{idx}"), Uuid::new_v4())
                })
                .collect(),
            ports: Vec::new(),
            placement: Default::default(),
        },
        depends_on: Vec::new(),
        replicas: 1,
        readiness: None,
        public_port,
        public_protocol,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }
}

pub(super) struct TestVolumeRegistry {
    pub(super) registry: VolumeRegistry,
    _dir: TempDir,
}

struct TestNetworkRegistry {
    registry: NetworkRegistry,
    _dir: TempDir,
}

/// Builds one isolated volume registry backed by temporary stores.
async fn make_test_volume_registry() -> TestVolumeRegistry {
    let dir = tempfile::tempdir().expect("create volume tempdir");
    let db_path = dir.path().join("volumes.redb");
    let db =
        Arc::new(mantissa_store::database::Database::create(db_path).expect("create volume db"));
    let actor = Uuid::new_v4();
    let spec_store = open_volume_spec_store(db.clone(), actor).expect("open volume spec store");
    spec_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume spec store");
    let node_store = open_volume_node_store(db.clone(), actor).expect("open volume node store");
    node_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume node store");
    let plan_store =
        open_replicated_volume_plan_store(db.clone(), actor).expect("open volume plan store");
    plan_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume plan store");
    let status_store = open_replicated_volume_group_status_store(db.clone(), actor)
        .expect("open volume group status store");
    status_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume group status store");
    let capacity_store = open_replicated_volume_capacity_request_store(db, actor)
        .expect("open volume capacity store");
    capacity_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild volume capacity store");
    TestVolumeRegistry {
        registry: VolumeRegistry::new(
            spec_store,
            node_store,
            plan_store,
            status_store,
            capacity_store,
        ),
        _dir: dir,
    }
}

/// Builds one isolated network registry backed by temporary stores.
async fn make_test_network_registry() -> TestNetworkRegistry {
    let dir = tempfile::tempdir().expect("create network tempdir");
    let db_path = dir.path().join("networks.redb");
    let db =
        Arc::new(mantissa_store::database::Database::create(db_path).expect("create network db"));
    let actor = Uuid::new_v4();
    let spec_store = open_network_spec_store(db.clone(), actor).expect("open network spec store");
    spec_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network spec store");
    let peer_store = open_network_peer_store(db.clone(), actor).expect("open network peer store");
    peer_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network peer store");
    let attachment_store =
        open_network_attachment_store(db.clone(), actor).expect("open network attachment store");
    attachment_store
        .rebuild_mst_from_disk()
        .await
        .expect("rebuild network attachment store");
    TestNetworkRegistry {
        registry: NetworkRegistry::new(
            spec_store,
            peer_store,
            attachment_store,
            open_network_address_store(db.clone(), actor).expect("open address claims"),
            db,
        )
        .expect("restore local network state"),
        _dir: dir,
    }
}

/// Public endpoints must stay unambiguous inside a single manifest.
#[test]
fn collect_public_port_claims_rejects_duplicate_template_claims() {
    let err = collect_public_port_claims(
        "demo-service",
        &[
            make_public_template("api", 1, Some(443), Some(ServicePortProtocol::Tcp)),
            make_public_template("metrics", 1, Some(443), Some(ServicePortProtocol::Tcp)),
        ],
    )
    .expect_err("duplicate public port should fail");

    assert!(
        err.to_string()
            .contains("declares duplicate public port 443/tcp")
    );
}

/// Public endpoints must stay pinned to exactly one network to keep NodePort ownership simple.
#[test]
fn collect_public_port_claims_requires_exactly_one_network() {
    let err = collect_public_port_claims(
        "demo-service",
        &[make_public_template(
            "api",
            2,
            Some(443),
            Some(ServicePortProtocol::Tcp),
        )],
    )
    .expect_err("multiple networks should fail");

    assert!(
        err.to_string()
            .contains("must attach to exactly one network when public_port is set")
    );
}

/// Public endpoints and static host ports share one node socket ownership namespace.
#[test]
fn public_port_claims_reject_template_host_port_overlap() {
    let mut template = make_public_template("api", 1, Some(18080), Some(ServicePortProtocol::Tcp));
    template.execution.ports = vec![WorkloadPortBinding {
        name: "http".to_string(),
        target_port: 8080,
        host_port: 18080,
        host_ip: "127.0.0.1".to_string(),
        protocol: WorkloadPortProtocol::Tcp,
    }];
    let claims = collect_public_port_claims("demo-service", &[template.clone()])
        .expect("collect public claims");

    let err = ensure_public_ports_do_not_overlap_template_host_ports(
        "demo-service",
        claims.as_slice(),
        &[template],
    )
    .expect_err("host port should conflict with public port");

    assert!(
        err.to_string()
            .contains("already claims public port 18080/tcp")
    );
}

/// Public endpoint admission must reject node-local bridge networks.
#[tokio::test(flavor = "current_thread")]
async fn network_contracts_reject_public_port_on_bridge_network() {
    let network_registry = make_test_network_registry().await;
    let bridge = make_bridge_network_spec("local-app");
    network_registry
        .registry
        .upsert_spec(bridge.clone())
        .await
        .expect("persist bridge network");

    let mut template = make_public_template("api", 0, Some(8080), Some(ServicePortProtocol::Tcp));
    template.execution.networks = vec![make_template_network(&bridge.name, bridge.id)];

    let err = validate_network_contracts("demo-service", &[template], &network_registry.registry)
        .expect_err("bridge network must reject public_port");

    assert!(err.to_string().contains("cannot set public_port on bridge"));
}

/// Dependency-ordered service replicas carry target-admission checks for shared networks only.
#[test]
fn missing_template_requests_include_shared_network_dependency_requirements() {
    let service_id = Uuid::new_v4();
    let shared_network = Uuid::new_v4();
    let isolated_network = Uuid::new_v4();
    let mut backend = make_public_template("backend", 0, None, None);
    backend.execution.networks = vec![make_template_network("shared", shared_network)];
    let mut frontend = make_public_template("frontend", 0, None, None);
    frontend.depends_on = vec!["backend".to_string()];
    frontend.execution.networks = vec![
        make_template_network("shared", shared_network),
        make_template_network("isolated", isolated_network),
    ];
    let templates = vec![backend, frontend.clone()];

    let requests = build_missing_template_requests(
        "demo",
        service_id,
        7,
        &frontend,
        &templates,
        &BTreeMap::new(),
        &HashMap::new(),
    );

    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].dependency_requirements.len(), 1);
    let requirement = &requests[0].dependency_requirements[0];
    assert_eq!(requirement.network_id, shared_network);
    assert_eq!(requirement.service_name, "demo");
    assert_eq!(requirement.template_name, "backend");
}

/// Services in non-terminal states should keep exclusive ownership of their declared ports.
#[test]
fn service_reserves_public_ports_until_stop_finishes() {
    assert!(service_reserves_public_ports(ServiceStatus::Running));
    assert!(service_reserves_public_ports(ServiceStatus::Deploying));
    assert!(service_reserves_public_ports(ServiceStatus::Failed));
    assert!(!service_reserves_public_ports(ServiceStatus::Stopping));
    assert!(!service_reserves_public_ports(ServiceStatus::Stopped));
}

/// Builds one simple local volume spec for fallback-policy tests.
fn make_local_volume_spec(name: &str, bound_node_id: Option<Uuid>) -> VolumeSpecValue {
    VolumeSpecValue::new(VolumeSpecDraft {
        name: name.to_string(),
        driver: VolumeDriver::Local(LocalVolumeSpec::managed(FilesystemOwnership::Daemon)),
        access_mode: VolumeAccessMode::ReadWriteOnce,
        binding_mode: if bound_node_id.is_some() {
            VolumeBindingMode::Immediate
        } else {
            VolumeBindingMode::WaitForFirstConsumer
        },
        reclaim_policy: VolumeReclaimPolicy::Retain,
        initial_capacity_bytes: None,
        labels: Vec::new(),
        bound_node_id,
        bound_node_name: bound_node_id.map(|_| "node-a".to_string()),
    })
}

/// Builds one bound replicated volume for placement fallback tests.
fn make_replicated_volume_spec(name: &str, bound_node_id: Uuid) -> VolumeSpecValue {
    let mut spec = VolumeSpecValue::new(VolumeSpecDraft {
        name: name.to_string(),
        driver: VolumeDriver::Replicated(ReplicatedVolumeSpec {
            ownership: FilesystemOwnership::Daemon,
            filesystem: crate::volumes::types::ReplicatedVolumeFilesystem::Ext4,
        }),
        access_mode: VolumeAccessMode::ReadWriteOnce,
        binding_mode: VolumeBindingMode::WaitForFirstConsumer,
        reclaim_policy: VolumeReclaimPolicy::Retain,
        initial_capacity_bytes: Some(64 * 1_024 * 1_024),
        labels: Vec::new(),
        bound_node_id: Some(bound_node_id),
        bound_node_name: Some("node-a".to_string()),
    });
    spec.plan_coordinator_node_id = Some(bound_node_id);
    spec
}

/// Builds one node-local bridge network spec for placement and fallback tests.
pub(super) fn make_bridge_network_spec(name: &str) -> NetworkSpecValue {
    NetworkSpecValue::new(NetworkSpecDraft {
        name: name.to_string(),
        description: "node-local bridge test network".to_string(),
        driver: NetworkDriver::Bridge,
        subnet_cidr: "10.77.0.0/24".to_string(),
        vni: 0,
        mtu: 0,
        sealed: false,
        bpf_programs: Vec::new(),
    })
}

/// Builds one service network requirement pointing at a known test network.
fn make_template_network(name: &str, network_id: Uuid) -> TaskTemplateNetworkRequirement {
    TaskTemplateNetworkRequirement::new(name.to_string(), network_id)
}

/// Builds one default resolved execution spec for test request setup.
fn empty_resolved_execution(image: &str) -> ResolvedExecutionSpec {
    ResolvedExecutionSpec {
        resolved_execution: None,
        sandbox_policy: None,
        image: image.to_string(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        restart_policy: None,
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        ports: Vec::new(),
        placement: Default::default(),
    }
}

/// Builds one default service execution spec so test task templates only override meaningful fields.
fn empty_service_execution(image: &str) -> ExecutionSpec<TaskTemplateNetworkRequirement> {
    ExecutionSpec {
        resolved_execution: None,
        sandbox_policy: None,
        image: image.to_string(),
        command: Vec::new(),
        tty: false,
        cpu_millis: 100,
        memory_bytes: 64 * 1_024 * 1_024,
        gpu: Default::default(),
        restart_policy: None,
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        ports: Vec::new(),
        placement: Default::default(),
    }
}

/// Builds one minimal workload start request that mounts exactly one volume.
fn make_volume_request(
    volume_id: Uuid,
    volume_name: &str,
    target_node: Option<Uuid>,
) -> WorkloadStartRequest {
    WorkloadStartRequest {
        name: "demo-task".to_string(),
        execution: ResolvedExecutionSpec {
            volumes: vec![WorkloadVolumeMount {
                volume_id,
                volume_name: volume_name.to_string(),
                target: "/var/lib/app".to_string(),
                read_only: false,
            }],
            ..empty_resolved_execution("ghcr.io/demo/app:latest")
        },
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node,
    }
}

/// Builds one minimal workload start request for fallback-policy tests.
fn make_request(target_node: Option<Uuid>) -> WorkloadStartRequest {
    WorkloadStartRequest {
        name: "demo-task".to_string(),
        execution: empty_resolved_execution("ghcr.io/demo/app:latest"),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        gpu_device_ids: Vec::new(),
        id: Some(Uuid::new_v4()),
        slot_ids: Vec::new(),
        owner: None,
        dependency_requirements: Vec::new(),
        service_placement_preferences: Vec::new(),
        target_node,
    }
}

/// Builds a minimal task spec for reschedule planning tests.
#[allow(dead_code)]
fn make_task(
    id: Uuid,
    node_id: Uuid,
    service_name: &str,
    template: &str,
    state: WorkloadPhase,
) -> WorkloadSpec {
    WorkloadSpec {
        resolved_execution: None,
        sandbox_policy: None,
        execution_assignment: None,
        id,
        name: format!("{service_name}-{template}-1-test"),
        image: "ghcr.io/demo/app:latest".to_string(),
        execution_platform: ExecutionPlatform::Oci,
        isolation_mode: crate::workload::model::IsolationMode::Standard,
        isolation_profile: None,
        state,
        phase_reason: None,
        phase_progress: None,
        created_at: Utc::now().to_rfc3339(),
        updated_at: Utc::now().to_rfc3339(),
        command: Vec::new(),
        tty: false,
        node_id,
        node_name: format!("node-{node_id}"),
        slot_ids: Vec::new(),
        slot_id: None,
        cpu_millis: 0,
        memory_bytes: 0,
        gpu: Default::default(),
        gpu_device_ids: Vec::new(),
        restart_policy: None,
        termination_grace_period_secs: None,
        pre_stop_command: None,
        liveness: None,
        env: Vec::new(),
        registry_auth: None,
        secret_files: Vec::new(),
        volumes: Vec::new(),
        networks: Vec::new(),
        ports: Vec::new(),
        owner: Some(WorkloadOwner::ServiceReplica(WorkloadServiceMetadata::new(
            service_name,
            template,
            1,
        ))),
        lease_id: None,
        lease_coordinator_node_id: None,
        admission_group_id: None,
        admission_state: WorkloadAdmissionState::None,
        task_epoch: 0,
        phase_version: 0,
        launch_attempt: 0,
        last_terminal_observed_launch: None,
    }
}

/// A missing replica can wait for replication until the deadline. A confirmed failure
/// from another replica of the same dependency must still stop the deployment.
#[tokio::test]
async fn missing_dependency_rows_respect_the_deadline_and_observed_failures() {
    use super::deployment::DependencyGateContext;

    tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = service_test_node().await;
            let service_name = "dependency-failure";
            let missing_id = Uuid::new_v4();
            let failed_id = Uuid::new_v4();
            let assignments = HashMap::from([("backend".to_owned(), vec![missing_id, failed_id])]);
            let gate = DependencyGateContext {
                service_id: compute_service_id(service_name),
                manifest_id: Uuid::new_v4(),
                service_name,
                template_name: "frontend",
                depends_on: &["backend".to_owned()],
                template_replica_counts: &HashMap::from([("backend".to_owned(), 2)]),
                deployment_policy: &ServiceDeploymentPolicy {
                    healthy_deadline_secs: 1,
                    ..ServiceDeploymentPolicy::default()
                },
            };
            let services = &node.controllers.services;
            let wait = || services.wait_for_dependency_task_ids_ready(gate, &assignments);

            let error = wait()
                .await
                .expect_err("missing rows must reach the health deadline");
            assert!(
                error
                    .to_string()
                    .contains("timed out waiting for dependencies"),
                "expected the dependency health deadline, got {error:#}"
            );

            let failed = make_task(
                failed_id,
                Uuid::new_v4(),
                service_name,
                "backend",
                WorkloadPhase::Failed,
            );
            node.stores
                .workloads
                .upsert(&failed_id.into(), spec_to_value(&failed).into())
                .await
                .expect("deliver the failed backend while its sibling is still missing");

            let error = wait()
                .await
                .expect_err("a failed backend must stop the deployment");
            assert!(
                error.to_string().contains("entered terminal state Failed"),
                "expected the backend failure, got {error:#}"
            );
        }))
        .await;
}

/// Ensures service replica launch requests preserve graceful termination metadata.
#[test]
fn replica_request_preserves_termination_grace_period() {
    let desired_id = Uuid::new_v4();
    let template = TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: ExecutionSpec {
            termination_grace_period_secs: Some(42),
            pre_stop_command: Some(vec!["/bin/sh".into(), "-c".into(), "sleep 1".into()]),
            ..empty_service_execution("ghcr.io/demo/api:latest")
        },
        depends_on: Vec::new(),
        replicas: 1,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    };

    let request = template.replica_start_request("demo-service", 0, 1, desired_id, None);

    assert_eq!(request.termination_grace_period_secs, Some(42));
    assert_eq!(
        request.pre_stop_command,
        Some(vec!["/bin/sh".into(), "-c".into(), "sleep 1".into()])
    );
}

/// Ensures start-first replica requests carry structured slot and handoff provenance.
#[test]
fn replica_handoff_request_records_source_slot() {
    let previous_task_id = Uuid::new_v4();
    let desired_id = Uuid::new_v4();
    let template = TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 3,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    };

    let request = template.replica_handoff_start_request(
        "demo-service",
        4,
        2,
        previous_task_id,
        desired_id,
        None,
    );
    let metadata = request
        .owner
        .as_ref()
        .and_then(WorkloadOwner::as_service_replica)
        .expect("service ownership metadata");

    assert_eq!(metadata.service_epoch, 4);
    assert_eq!(metadata.replica, 2);
    assert_eq!(
        metadata
            .handoff
            .as_ref()
            .map(|handoff| handoff.previous_task_id),
        Some(previous_task_id)
    );
}

/// Ensures replica slots map task ids in template/replica order.
#[test]
fn replica_slots_follow_template_order() {
    let replica_ids = vec![Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
    let spec = ServiceSpecValue::new(
        Uuid::new_v4(),
        "manifest",
        "demo-service",
        vec![
            TaskTemplateSpecValue {
                name: "api".into(),
                execution_platform: Default::default(),
                isolation_mode: Default::default(),
                isolation_profile: None,
                execution: empty_service_execution("ghcr.io/demo/api:latest"),
                depends_on: Vec::new(),
                replicas: 2,
                readiness: None,
                public_port: None,
                public_protocol: None,
                public_source_cidrs: Vec::new(),
                public_ingress: Default::default(),
                placement_preferences: Vec::new(),
                autoscale: None,
            },
            TaskTemplateSpecValue {
                name: "web".into(),
                execution_platform: Default::default(),
                isolation_mode: Default::default(),
                isolation_profile: None,
                execution: empty_service_execution("ghcr.io/demo/web:latest"),
                depends_on: Vec::new(),
                replicas: 1,
                readiness: None,
                public_port: None,
                public_protocol: None,
                public_source_cidrs: Vec::new(),
                public_ingress: Default::default(),
                placement_preferences: Vec::new(),
                autoscale: None,
            },
        ],
        replica_ids.clone(),
    );

    let slots = build_replica_slots(&spec);
    assert_eq!(slots.len(), 3);
    assert_eq!(slots[0].replica_id, Some(replica_ids[0]));
    assert_eq!(slots[1].replica_id, Some(replica_ids[1]));
    assert_eq!(slots[2].replica_id, Some(replica_ids[2]));
    assert_eq!(slots[0].template.name, "api");
    assert_eq!(slots[1].template.name, "api");
    assert_eq!(slots[2].template.name, "web");
}

/// Ensures slot ownership selection is deterministic across candidate orderings.
#[test]
fn slot_owner_is_deterministic() {
    let service_id = Uuid::new_v4();
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);
    let node_c = Uuid::from_bytes([3u8; 16]);
    let candidates = vec![node_a, node_b, node_c];
    let mut reversed = candidates.clone();
    reversed.reverse();

    let owner = select_slot_owner(service_id, "api", 1, &candidates).expect("owner");
    let owner_reversed = select_slot_owner(service_id, "api", 1, &reversed).expect("owner");
    assert_eq!(owner, owner_reversed);
}

/// Ensures cleanup ownership selection is deterministic across candidate orderings.
#[test]
fn cleanup_owner_is_deterministic() {
    let task_id = Uuid::new_v4();
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);
    let candidates = vec![node_a, node_b];
    let mut reversed = candidates.clone();
    reversed.reverse();

    let owner = select_task_owner(task_id, &candidates).expect("owner");
    let owner_reversed = select_task_owner(task_id, &reversed).expect("owner");
    assert_eq!(owner, owner_reversed);
}

/// Ensures rollout ownership selection is deterministic across candidate orderings.
#[test]
fn generation_owner_is_deterministic() {
    let service_id = Uuid::new_v4();
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);
    let node_c = Uuid::from_bytes([3u8; 16]);
    let candidates = vec![node_a, node_b, node_c];
    let mut reversed = candidates.clone();
    reversed.reverse();

    let owner = select_generation_owner(service_id, 7, &candidates).expect("owner");
    let owner_reversed = select_generation_owner(service_id, 7, &reversed).expect("owner");
    assert_eq!(owner, owner_reversed);
}

/// Ensures target nodes are grouped the same way regardless of input order.
#[test]
fn service_deployment_groups_are_deterministic() {
    let targets = (1u128..=10).map(Uuid::from_u128).collect::<Vec<_>>();
    let mut reversed_targets = targets.clone();
    reversed_targets.reverse();
    reversed_targets.push(targets[0]);

    let groups = build_service_deployment_groups(&targets, 3);
    let reversed = build_service_deployment_groups(&reversed_targets, 3);

    assert_eq!(groups, reversed);
}

/// Ensures every target node appears in exactly one deployment group.
#[test]
fn service_deployment_groups_include_each_target_once() {
    let targets = (1u128..=10).map(Uuid::from_u128).collect::<Vec<_>>();
    let groups = build_service_deployment_groups(&targets, 4);

    assert_eq!(groups.len(), 3);
    assert!(groups.iter().all(|group| group.target_node_ids.len() <= 4));

    let mut seen = HashSet::new();
    for group in &groups {
        for target in &group.target_node_ids {
            assert!(seen.insert(*target), "target {target} assigned twice");
        }
    }

    let expected = targets.into_iter().collect::<HashSet<_>>();
    assert_eq!(seen, expected);
}

/// Ensures a node receiving tasks is used as coordinator when it is eligible.
#[test]
fn coordinator_selection_prefers_nodes_that_run_tasks() {
    let service_id = Uuid::from_u128(44);
    let targets = (1u128..=6).map(Uuid::from_u128).collect::<Vec<_>>();
    let outside = Uuid::from_u128(99);
    let mut eligible = targets.clone();
    eligible.push(outside);

    let groups = build_service_deployment_groups(&targets, 2);
    let selector = DeploymentCoordinatorSelector::new(&eligible);

    assert!(!groups.is_empty());
    for (batch_index, group) in groups.into_iter().enumerate() {
        let coordinator = selector
            .select(service_id, 3, batch_index, &group.target_node_ids)
            .expect("coordinator");
        assert!(
            group.target_node_ids.contains(&coordinator),
            "coordinator {} should be one of {:?}",
            coordinator,
            group.target_node_ids
        );
    }
}

/// Ensures another eligible node is used when no task destination may coordinate.
#[test]
fn coordinator_selection_uses_another_eligible_node() {
    let service_id = Uuid::from_u128(45);
    let targets = (1u128..=6).map(Uuid::from_u128).collect::<Vec<_>>();
    let eligible = vec![Uuid::from_u128(100), Uuid::from_u128(101)];
    let mut reversed_eligible = eligible.clone();
    reversed_eligible.reverse();

    let groups = build_service_deployment_groups(&targets, 2);
    let selector = DeploymentCoordinatorSelector::new(&eligible);
    let reversed_selector = DeploymentCoordinatorSelector::new(&reversed_eligible);
    let coordinators = groups
        .iter()
        .enumerate()
        .map(|(batch_index, group)| {
            selector.select(service_id, 4, batch_index, &group.target_node_ids)
        })
        .collect::<Vec<_>>();
    let reversed = groups
        .iter()
        .enumerate()
        .map(|(batch_index, group)| {
            reversed_selector.select(service_id, 4, batch_index, &group.target_node_ids)
        })
        .collect::<Vec<_>>();

    assert_eq!(coordinators, reversed);
    assert!(
        coordinators
            .into_iter()
            .zip(groups)
            .all(|(coordinator, group)| {
                coordinator.is_some_and(|node_id| {
                    eligible.contains(&node_id) && !group.target_node_ids.contains(&node_id)
                })
            })
    );
}

/// Ensures slot targets are deterministic regardless of candidate ordering.
#[test]
fn slot_targets_are_deterministic() {
    let service_id = Uuid::new_v4();
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);
    let node_c = Uuid::from_bytes([3u8; 16]);
    let candidates = vec![node_a, node_b, node_c];
    let mut reversed = candidates.clone();
    reversed.reverse();

    let task_templates = vec![
        TaskTemplateSpecValue {
            name: "backend".into(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: empty_service_execution("ghcr.io/demo/backend:latest"),
            depends_on: Vec::new(),
            replicas: 2,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
            placement_preferences: Vec::new(),
            autoscale: None,
        },
        TaskTemplateSpecValue {
            name: "curl".into(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: empty_service_execution("curlimages/curl:latest"),
            depends_on: Vec::new(),
            replicas: 1,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
            placement_preferences: Vec::new(),
            autoscale: None,
        },
    ];

    let targets = compute_slot_targets(service_id, &task_templates, &candidates);
    let targets_reversed = compute_slot_targets(service_id, &task_templates, &reversed);

    assert_eq!(targets, targets_reversed);
}

/// Ensures slot targets spread replicas evenly when nodes are available.
#[test]
fn slot_targets_balance_total_replicas() {
    let service_id = Uuid::new_v4();
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);
    let node_c = Uuid::from_bytes([3u8; 16]);
    let candidates = vec![node_a, node_b, node_c];

    let task_templates = vec![
        TaskTemplateSpecValue {
            name: "backend".into(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: empty_service_execution("ghcr.io/demo/backend:latest"),
            depends_on: Vec::new(),
            replicas: 2,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
            placement_preferences: Vec::new(),
            autoscale: None,
        },
        TaskTemplateSpecValue {
            name: "curl".into(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: empty_service_execution("curlimages/curl:latest"),
            depends_on: Vec::new(),
            replicas: 1,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
            placement_preferences: Vec::new(),
            autoscale: None,
        },
    ];

    let targets = compute_slot_targets(service_id, &task_templates, &candidates);
    let mut counts: HashMap<Uuid, usize> = HashMap::new();
    for node_id in targets.values() {
        *counts.entry(*node_id).or_insert(0) += 1;
    }

    assert_eq!(targets.len(), 3);
    assert_eq!(counts.get(&node_a).copied().unwrap_or(0), 1);
    assert_eq!(counts.get(&node_b).copied().unwrap_or(0), 1);
    assert_eq!(counts.get(&node_c).copied().unwrap_or(0), 1);
}

/// Service placement tests use the same registry lookups as deployment and repair.
pub(super) struct PlacementFixture {
    networks: TestNetworkRegistry,
    pub(super) volumes: TestVolumeRegistry,
    pub(super) inventory: ServicePlacementInventory,
    bridge: NetworkSpecValue,
    pub(super) nodes: [Uuid; 2],
}

impl PlacementFixture {
    /// Set up two workers and a local bridge shared by dependent templates.
    pub(super) async fn new() -> Self {
        let networks = make_test_network_registry().await;
        let bridge = make_bridge_network_spec("local-app");
        networks
            .registry
            .upsert_spec(bridge.clone())
            .await
            .expect("persist bridge");

        Self {
            networks,
            volumes: make_test_volume_registry().await,
            inventory: ServicePlacementInventory::default(),
            bridge,
            nodes: [1, 2].map(Uuid::from_u128),
        }
    }

    /// Build the inputs for a single deployment using the current free GPUs.
    pub(super) fn context<'a>(
        &'a self,
        templates: &'a [TaskTemplateSpecValue],
    ) -> SlotTargetContext<'a> {
        SlotTargetContext {
            service_name: "demo-service",
            service_id: compute_service_id("demo-service"),
            service_epoch: 0,
            task_templates: templates,
            eligible_nodes: &self.nodes,
            placement_nodes: &[],
            placement_inventory: &self.inventory,
            network_registry: &self.networks.registry,
            volume_registry: &self.volumes.registry,
        }
    }

    /// Attach a template to the local bridge and declare its upstream dependencies.
    fn template(&self, name: &str, dependencies: &[&str]) -> TaskTemplateSpecValue {
        let mut template = make_public_template(name, 0, None, None);
        template.execution.networks =
            vec![make_template_network(&self.bridge.name, self.bridge.id)];
        template.depends_on = dependencies.iter().map(|name| name.to_string()).collect();
        template
    }

    /// Bind a template's data directory to one worker through a local volume.
    pub(super) async fn bind_volume(&self, template: &mut TaskTemplateSpecValue, node: Uuid) {
        let volume = make_local_volume_spec(&format!("{}-data", template.name), Some(node));
        self.volumes
            .registry
            .upsert_spec(volume.clone())
            .await
            .expect("persist local volume");

        template.execution.volumes.push(WorkloadVolumeMount {
            volume_id: volume.id,
            volume_name: volume.name,
            target: "/data".to_string(),
            read_only: false,
        });
    }

    /// Advertise a worker's free devices through the same GPU groups as a scheduler digest.
    fn set_gpus(&mut self, node: Uuid, model: &str, count: u32) {
        use crate::gpu::{GpuCapabilities, GpuCapacity, GpuInventory};

        let group = GpuCapacity {
            platform: ExecutionPlatform::Oci,
            capabilities: GpuCapabilities {
                model: model.into(),
                ..Default::default()
            },
            count,
        };
        self.inventory
            .free_gpus
            .insert(node, GpuInventory::remote(std::iter::once(group)));
    }
}

/// Extra downstream replicas wrap around to their corresponding upstream replica.
#[tokio::test(flavor = "current_thread")]
async fn bridge_dependencies_colocate_replica_targets() {
    let fixture = PlacementFixture::new().await;
    let mut backend = fixture.template("backend", &[]);
    backend.replicas = 2;
    let mut worker = fixture.template("worker", &["backend"]);
    worker.replicas = 3;

    let templates = [backend, worker];
    let context = fixture.context(&templates);
    let targets = compute_effective_slot_targets(&context).expect("place bridge replicas");
    let target = |name, replica| targets[&SlotKey::new(context.service_id, name, replica)];

    assert_ne!(target("backend", 1), target("backend", 2));
    assert_eq!(target("worker", 1), target("backend", 1));
    assert_eq!(target("worker", 2), target("backend", 2));
    assert_eq!(target("worker", 3), target("backend", 1));
}

/// An unavailable volume node or conflicting bindings must never split a bridge.
#[tokio::test(flavor = "current_thread")]
async fn bridge_dependency_rejects_conflicting_local_volume_target() {
    let fixture = PlacementFixture::new().await;
    let [first, second] = fixture.nodes;
    let mut templates = [
        fixture.template("backend", &[]),
        fixture.template("worker", &["backend"]),
    ];
    fixture.bind_volume(&mut templates[1], second).await;

    let mut context = fixture.context(&templates);
    context.eligible_nodes = &fixture.nodes[..1];
    let err = compute_effective_slot_targets(&context).expect_err("volume node is ineligible");
    assert!(err.to_string().contains("cannot be co-located"));

    fixture.bind_volume(&mut templates[0], first).await;
    let err = compute_effective_slot_targets(&fixture.context(&templates))
        .expect_err("the local volumes require different nodes");
    assert!(err.to_string().contains("cannot be co-located"));
}

/// A flexible request must leave the volume owner's only GPU for the bound worker.
#[tokio::test(flavor = "current_thread")]
async fn gpu_volume_target_takes_precedence_over_service_affinity() {
    use crate::scheduler::placement::ServicePlacementPreference;

    let mut fixture = PlacementFixture::new().await;
    let [other, bound] = fixture.nodes;
    fixture.set_gpus(other, "H100", 1);
    fixture.set_gpus(bound, "H100", 1);
    fixture
        .inventory
        .preferences
        .record_service_replica(bound, "demo-service", "cache");

    let mut flexible = make_public_template("api", 0, None, None);
    flexible.execution.gpu.count = 1;
    flexible
        .placement_preferences
        .push(ServicePlacementPreference::ServiceAffinity);
    let mut worker = make_public_template("worker", 0, None, None);
    worker.execution.gpu.count = 1;
    fixture.bind_volume(&mut worker, bound).await;

    let requests =
        build_start_requests(fixture.context(&[flexible, worker])).expect("place both GPUs");

    assert_eq!(requests[0].target_node, Some(other));
    assert_eq!(requests[1].target_node, Some(bound));
}

/// A GPU on another worker cannot satisfy a local volume's binding.
#[tokio::test(flavor = "current_thread")]
async fn bound_gpu_replica_rejects_an_incompatible_device_on_its_node() {
    let mut fixture = PlacementFixture::new().await;
    let [bound, other] = fixture.nodes;
    fixture.set_gpus(bound, "A100", 1);
    fixture.set_gpus(other, "H100", 1);

    let mut worker = make_public_template("worker", 0, None, None);
    worker.execution.gpu.count = 1;
    worker.execution.gpu.model = "H100".into();
    fixture.bind_volume(&mut worker, bound).await;
    let templates = [worker];

    let err = compute_effective_slot_targets(&fixture.context(&templates))
        .expect_err("the volume node has no matching GPU");
    assert!(err.to_string().contains(&bound.to_string()));

    // An offline binding still identifies the volume that needs repair.
    let mut context = fixture.context(&templates);
    context.eligible_nodes = &fixture.nodes[1..];
    let targets = compute_effective_slot_targets(&context).expect("keep the offline binding");
    assert_eq!(
        targets[&SlotKey::new(context.service_id, "worker", 1)],
        bound
    );
}

/// A CPU dependency must follow the worker to the only node with the requested GPU.
#[tokio::test(flavor = "current_thread")]
async fn gpu_model_constrains_the_entire_bridge_dependency_chain() {
    let mut fixture = PlacementFixture::new().await;
    let [compatible, other] = fixture.nodes;
    fixture.set_gpus(compatible, "H100", 1);
    fixture.set_gpus(other, "A100", 1);

    let backend = fixture.template("backend", &[]);
    let proxy = fixture.template("proxy", &["backend"]);
    let mut worker = fixture.template("worker", &["backend", "proxy"]);
    worker.execution.gpu.count = 1;
    worker.execution.gpu.model = "H100".into();

    let templates = [backend, proxy, worker];
    let mut reversed = templates.clone();
    reversed.reverse();

    for order in [&templates, &reversed] {
        let requests = build_start_requests(fixture.context(order)).expect("place H100 worker");

        assert_eq!(requests.len(), 3);
        for request in requests {
            assert_eq!(request.target_node, Some(compatible));
        }
    }
}

/// Two GPU replicas on one bridge need two distinct cards on a single worker.
#[tokio::test(flavor = "current_thread")]
async fn bridge_gpu_capacity_cannot_be_combined_across_workers() {
    let mut fixture = PlacementFixture::new().await;
    let [small, large] = fixture.nodes;
    fixture.set_gpus(small, "H100", 1);
    fixture.set_gpus(large, "H100", 1);

    let mut backend = fixture.template("backend", &[]);
    backend.execution.gpu.count = 1;
    let mut worker = fixture.template("worker", &["backend"]);
    worker.execution.gpu.count = 1;
    let templates = [backend, worker];

    let err = compute_effective_slot_targets(&fixture.context(&templates))
        .expect_err("no worker has both GPUs");
    assert!(err.to_string().contains("cannot be co-located"));

    fixture.set_gpus(large, "H100", 2);
    let requests = build_start_requests(fixture.context(&templates)).expect("place GPU pair");
    assert_eq!(requests[0].target_node, Some(large));
    assert_eq!(requests[1].target_node, Some(large));
}

/// Replanning must keep active bridge replicas in place without charging their GPUs twice.
#[tokio::test(flavor = "current_thread")]
async fn running_bridge_replica_pins_only_the_missing_gpu_request() {
    let mut fixture = PlacementFixture::new().await;
    let [busy, other] = fixture.nodes;
    fixture.set_gpus(busy, "H100", 1);
    fixture.set_gpus(other, "H100", 1);

    let backend = fixture.template("backend", &[]);
    let mut worker = fixture.template("worker", &["backend"]);
    worker.execution.gpu.count = 1;
    let key = SlotKey::new(compute_service_id("demo-service"), "backend", 1);
    fixture.inventory.running_slots.insert(key, busy);

    // The second pair would prefer the busy node, but it can use either worker.
    let mut api = fixture.template("api", &["cache"]);
    api.execution.gpu.count = 1;
    api.placement_preferences
        .push(crate::scheduler::placement::ServicePlacementPreference::ServiceAffinity);
    fixture
        .inventory
        .preferences
        .record_service_replica(busy, "demo-service", "backend");

    let cache = fixture.template("cache", &[]);
    let mut templates = [api, cache, backend, worker];
    for count in [0, 1] {
        templates[2].execution.gpu.count = count;
        let requests = build_start_requests(fixture.context(&templates)).expect("use free cards");

        assert_eq!(requests[0].target_node, Some(other));
        assert_eq!(requests[1].target_node, Some(other));
        assert_eq!(requests[2].target_node, Some(busy));
        assert_eq!(requests[3].target_node, Some(busy));
    }
}

/// Unschedulable nodes must be excluded from deterministic placement targets.
#[test]
fn eligible_nodes_exclude_unschedulable_peers() {
    let local = Uuid::from_bytes([1u8; 16]);
    let draining = Uuid::from_bytes([2u8; 16]);
    let peer = Uuid::from_bytes([3u8; 16]);

    let eligible = build_eligible_nodes(
        local,
        true,
        false,
        [(draining, false, false), (peer, true, false)],
    );

    assert_eq!(eligible, vec![local, peer]);
}

/// Draining the local node must remove it from future deterministic placement.
#[test]
fn eligible_nodes_exclude_unschedulable_local_node() {
    let local = Uuid::from_bytes([1u8; 16]);
    let peer = Uuid::from_bytes([2u8; 16]);

    let eligible = build_eligible_nodes(local, false, false, [(peer, true, false)]);

    assert_eq!(eligible, vec![peer]);
}

/// Down peers must not remain eligible because no live node can execute their slot repairs.
#[test]
fn eligible_nodes_exclude_down_peers() {
    let local = Uuid::from_bytes([1u8; 16]);
    let down_peer = Uuid::from_bytes([2u8; 16]);
    let healthy_peer = Uuid::from_bytes([3u8; 16]);

    let eligible = build_eligible_nodes(
        local,
        true,
        false,
        [(down_peer, true, true), (healthy_peer, true, false)],
    );

    assert_eq!(eligible, vec![local, healthy_peer]);
}

/// Every inactive service update requests local cleanup, including the final stop.
#[test]
fn inactive_service_states_drain_local_tasks() {
    for status in [
        ServiceStatus::Stopping,
        ServiceStatus::Stopped,
        ServiceStatus::Failed,
    ] {
        assert!(status.drains_tasks(), "{status:?} should drain local tasks");
    }

    for status in [
        ServiceStatus::Deploying,
        ServiceStatus::Running,
        ServiceStatus::VolumeUnavailable,
    ] {
        assert!(!status.drains_tasks(), "{status:?} should keep its tasks");
    }
}

/// Builds a service spec with explicit status/timestamp for update-order tests.
fn build_service_spec_with_status(
    manifest_id: Uuid,
    status: ServiceStatus,
    updated_at: DateTime<Utc>,
    replica_ids: Vec<Uuid>,
) -> ServiceSpecValue {
    let task_templates = vec![TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 1,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }];

    let mut spec = ServiceSpecValue::new(
        manifest_id,
        "manifest",
        "demo-service",
        task_templates,
        replica_ids,
    );
    spec.status = status;
    spec.updated_at = updated_at.to_rfc3339();
    spec
}

/// Ensures stopped services reject stale cross-manifest running resurrection updates.
#[test]
fn stopped_rejects_manifest_mismatch_running_update() {
    let now = Utc::now();
    let mut current =
        build_service_spec_with_status(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
    current.service_epoch = 5;
    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Running,
        now + chrono::Duration::seconds(5),
        vec![Uuid::new_v4()],
    );
    incoming.service_epoch = 6;

    assert!(!should_accept_service_update(Some(&current), &incoming));
}

/// A deployment worker cannot submit a fresh deployment on behalf of the operator.
#[test]
fn stopped_rejects_a_bootstrap_from_a_worker() {
    let now = Utc::now();
    let mut current =
        build_service_spec_with_status(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
    current.service_epoch = 7;
    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Deploying,
        now + chrono::Duration::seconds(5),
        Vec::new(),
    );
    incoming.service_epoch = 8;

    assert!(!should_accept_service_update(Some(&current), &incoming));
}

/// Ensures stopped services reject manifest-mismatch deploy updates with prefilled task ids.
#[test]
fn stopped_rejects_manifest_mismatch_deploying_with_task_ids() {
    let now = Utc::now();
    let mut current =
        build_service_spec_with_status(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
    current.service_epoch = 9;
    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Deploying,
        now + chrono::Duration::seconds(5),
        vec![Uuid::new_v4()],
    );
    incoming.service_epoch = 10;

    assert!(!should_accept_service_update(Some(&current), &incoming));
}

/// Ensures plain prior-generation running values do not override a fresh deploying update.
#[test]
fn deploying_rejects_previous_generation_running_without_rollout_history() {
    let now = Utc::now();
    let mut current = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Deploying,
        now + chrono::Duration::seconds(5),
        Vec::new(),
    );
    current.service_epoch = 11;

    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Running,
        now + chrono::Duration::seconds(6),
        vec![Uuid::new_v4()],
    );
    incoming.service_epoch = 10;

    assert!(!should_accept_service_update(Some(&current), &incoming));
}

/// Ensures stale prior-generation failed values cannot block a fresh deploy bootstrap.
#[test]
fn deploying_rejects_previous_generation_failed_rollout_history_when_stale() {
    let now = Utc::now();
    let mut current = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Deploying,
        now + chrono::Duration::seconds(5),
        Vec::new(),
    );
    current.service_epoch = 21;

    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Failed,
        now,
        vec![Uuid::new_v4()],
    );
    incoming.service_epoch = 20;
    incoming.rollout = ServiceRolloutState {
        total_steps: 1,
        completed_steps: 0,
        failed_steps: 1,
        max_failures: 1,
        last_error: Some("older failed generation".into()),
        ..ServiceRolloutState::default()
    };

    assert!(!should_accept_service_update(Some(&current), &incoming));
}

/// Ensures explicit rollback completions accept immediate prior-generation updates.
#[test]
fn deploying_accepts_previous_generation_running_rollback() {
    let now = Utc::now();
    let mut incoming = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Running,
        now,
        vec![Uuid::new_v4()],
    );
    incoming.service_epoch = 10;
    incoming.rollout = ServiceRolloutState {
        total_steps: 1,
        completed_steps: 1,
        failed_steps: 1,
        max_failures: 1,
        last_error: Some("redeploy failed".into()),
        ..ServiceRolloutState::default()
    };

    let mut current = build_service_spec_with_status(
        Uuid::new_v4(),
        ServiceStatus::Deploying,
        now + chrono::Duration::seconds(5),
        Vec::new(),
    );
    current.service_epoch = 11;
    current.previous_generation = Some(ServicePreviousGeneration::from_service(&incoming));
    current.rollout = ServiceRolloutState {
        phase: ServiceRolloutPhase::RollingBack,
        total_steps: 1,
        completed_steps: 0,
        failed_steps: 1,
        max_failures: 1,
        last_error: Some("redeploy failed".into()),
    };

    assert!(should_accept_service_update(Some(&current), &incoming));
}

/// Ensures pulling tasks are treated as in-flight deployment work.
#[test]
fn classify_readiness_treats_pulling_as_inflight() {
    let states = vec![(Uuid::new_v4(), Some(WorkloadPhase::Pulling))];

    assert!(matches!(
        classify_readiness_states(&states),
        ReadinessClass::Inflight
    ));
}

/// Ensures fully running replicas are considered converged for readiness.
#[test]
fn classify_readiness_treats_all_running_as_success() {
    let states = vec![
        (Uuid::new_v4(), Some(WorkloadPhase::Running)),
        (Uuid::new_v4(), Some(WorkloadPhase::Running)),
    ];

    assert!(matches!(
        classify_readiness_states(&states),
        ReadinessClass::AllRunning
    ));
}

/// Ensures mixed running/terminal states are treated as degraded.
#[test]
fn classify_readiness_treats_mixed_terminal_states_as_degraded() {
    let states = vec![
        (Uuid::new_v4(), Some(WorkloadPhase::Running)),
        (Uuid::new_v4(), Some(WorkloadPhase::Failed)),
    ];

    assert!(matches!(
        classify_readiness_states(&states),
        ReadinessClass::Degraded
    ));
}

/// Ensures all-terminal states still consume the unhealthy readiness budget.
#[test]
fn classify_readiness_treats_all_terminal_states_as_unhealthy() {
    let states = vec![
        (Uuid::new_v4(), Some(WorkloadPhase::Failed)),
        (Uuid::new_v4(), Some(WorkloadPhase::Stopped)),
    ];

    assert!(matches!(
        classify_readiness_states(&states),
        ReadinessClass::Unhealthy
    ));
}

/// Ensures rollout startup timeout fails when task startup stays in-flight too long.
#[tokio::test]
async fn rollout_startup_timeout_fails_for_slow_start() {
    let task_id = Uuid::new_v4();
    let started = Instant::now();

    let result = wait_rollout_task_running_with_state_fetcher(
        "timeout-service",
        task_id,
        Duration::from_secs(1),
        Duration::from_secs(1),
        || async {
            if started.elapsed() < Duration::from_secs(2) {
                Ok(Some(WorkloadPhase::Pulling))
            } else {
                Ok(Some(WorkloadPhase::Running))
            }
        },
    )
    .await;

    assert!(result.is_err(), "slow startup should exceed timeout budget");
    let message = format!("{:#}", result.expect_err("expected timeout failure"));
    assert!(
        message.contains("timed out waiting for rollout task"),
        "expected timeout error, got: {message}"
    );
}

/// Ensures rollout startup timeout succeeds when startup completes within budget.
#[tokio::test]
async fn rollout_startup_timeout_allows_slow_start_with_larger_budget() {
    let task_id = Uuid::new_v4();
    let started = Instant::now();

    let result = wait_rollout_task_running_with_state_fetcher(
        "timeout-service",
        task_id,
        Duration::from_secs(10),
        Duration::from_secs(1),
        || async {
            if started.elapsed() < Duration::from_secs(2) {
                Ok(Some(WorkloadPhase::Pulling))
            } else {
                Ok(Some(WorkloadPhase::Running))
            }
        },
    )
    .await;

    assert!(
        result.is_ok(),
        "startup should succeed within relaxed timeout budget: {result:?}"
    );
}

/// Ensures deployment fast-tracks restarts for terminal task states.
#[test]
fn deployment_restarts_terminal_missing_slots_immediately() {
    let failed = make_task(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "demo",
        "api",
        WorkloadPhase::Failed,
    );
    let exited = make_task(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "demo",
        "api",
        WorkloadPhase::Exited(1),
    );
    let stopped = make_task(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "demo",
        "api",
        WorkloadPhase::Stopped,
    );

    assert!(should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        Some(&failed)
    ));
    assert!(should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        Some(&exited)
    ));
    assert!(should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        Some(&stopped)
    ));
}

/// Ensures non-terminal deployment states keep grace to avoid duplicate launches.
#[test]
fn deployment_keeps_missing_slot_grace_for_non_terminal_states() {
    let running = make_task(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "demo",
        "api",
        WorkloadPhase::Running,
    );
    let pending = make_task(
        Uuid::new_v4(),
        Uuid::new_v4(),
        "demo",
        "api",
        WorkloadPhase::Pending,
    );

    assert!(!should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        Some(&running)
    ));
    assert!(!should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        Some(&pending)
    ));
    assert!(!should_restart_missing_slot_immediately(
        ServiceStatus::Deploying,
        None
    ));
    assert!(!should_restart_missing_slot_immediately(
        ServiceStatus::Running,
        Some(&make_task(
            Uuid::new_v4(),
            Uuid::new_v4(),
            "demo",
            "api",
            WorkloadPhase::Failed
        ))
    ));
}

/// Ensures absent deployment rows stay unknown while assignment propagation can still be lagging.
#[test]
fn deploying_treats_absent_slot_rows_as_unknown() {
    let target_node = Uuid::new_v4();
    let pending = make_task(
        Uuid::new_v4(),
        target_node,
        "demo",
        "api",
        WorkloadPhase::Pending,
    );
    let healthy_targets = HashMap::from([(target_node, HealthStatus::Alive)]);
    let down_targets = HashMap::from([(target_node, HealthStatus::Down)]);

    assert!(deploying_missing_slot_is_unknown(
        ServiceStatus::Deploying,
        None,
        target_node,
        &healthy_targets
    ));
    assert!(
        !deploying_missing_slot_is_unknown(
            ServiceStatus::Deploying,
            None,
            target_node,
            &down_targets
        ),
        "a down target is evidence that the slot cannot keep progressing there"
    );
    assert!(!deploying_missing_slot_is_unknown(
        ServiceStatus::Deploying,
        Some(&pending),
        target_node,
        &healthy_targets
    ));
    assert!(!deploying_missing_slot_is_unknown(
        ServiceStatus::Running,
        None,
        target_node,
        &healthy_targets
    ));
}

/// Ensures rollout stop gating treats absent and terminal task states as reusable.
#[test]
fn rollout_stop_gate_accepts_absent_and_terminal_states() {
    assert!(rollout_task_stopped_or_absent(None));
    assert!(rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Stopped
    )));
    assert!(rollout_task_stopped_or_absent(Some(&WorkloadPhase::Failed)));
    assert!(rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Exited(1)
    )));
}

/// Ensures rollout stop gating blocks id reuse while tasks are still active.
#[test]
fn rollout_stop_gate_rejects_active_states() {
    assert!(!rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Pending
    )));
    assert!(!rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Pulling
    )));
    assert!(!rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Creating
    )));
    assert!(!rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Running
    )));
    assert!(!rollout_task_stopped_or_absent(Some(
        &WorkloadPhase::Stopping
    )));
}

/// Ensures deploy-time reconciliation waits for full task-id assignment.
#[test]
fn deploying_assignment_incomplete_detected() {
    let manifest_id = Uuid::new_v4();
    let tasks = vec![TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 3,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }];

    let mut deploying = ServiceSpecValue::new(
        manifest_id,
        "manifest",
        "demo-service",
        tasks.clone(),
        vec![Uuid::new_v4()],
    );
    deploying.set_status(ServiceStatus::Deploying);
    assert!(deploying_assignment_incomplete(&deploying));
    assert_eq!(expected_task_id_count(&deploying), 3);

    let mut complete = ServiceSpecValue::new(
        manifest_id,
        "manifest",
        "demo-service",
        tasks.clone(),
        vec![Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()],
    );
    complete.set_status(ServiceStatus::Deploying);
    assert!(!deploying_assignment_incomplete(&complete));

    let mut running = complete.clone();
    running.set_status(ServiceStatus::Running);
    assert!(!deploying_assignment_incomplete(&running));
}

/// Compact service progress should satisfy status output once one template is fully running.
#[test]
fn compact_progress_builds_single_template_running_status() {
    let manifest_id = Uuid::new_v4();
    let tasks = vec![TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 3,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }];
    let mut service = ServiceSpecValue::new(
        manifest_id,
        "manifest",
        "demo-service",
        tasks,
        vec![Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()],
    );
    service.service_epoch = 7;

    let mut progress = ServiceGenerationProgressRecord::new(
        service.id,
        service.service_name.clone(),
        service.service_epoch,
        Uuid::new_v4(),
        "node-a",
        "2026-01-01T00:00:00Z",
    );
    progress.counts.observed = 3;
    progress.counts.running = 3;

    let rows = compact_running_task_progress_for_service(&service, &[progress])
        .expect("complete compact progress should produce a status row");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name, "api");
    assert_eq!(rows[0].desired, 3);
    assert_eq!(rows[0].assigned, 3);
    assert_eq!(rows[0].running, 3);
    assert_eq!(rows[0].unknown, 0);
}

/// Partial compact progress should keep status on the exact task-row inspection path.
#[test]
fn compact_progress_defers_partial_status_to_exact_rows() {
    let manifest_id = Uuid::new_v4();
    let tasks = vec![TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 3,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }];
    let mut service = ServiceSpecValue::new(
        manifest_id,
        "manifest",
        "demo-service",
        tasks,
        vec![Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()],
    );
    service.service_epoch = 7;

    let mut progress = ServiceGenerationProgressRecord::new(
        service.id,
        service.service_name.clone(),
        service.service_epoch,
        Uuid::new_v4(),
        "node-a",
        "2026-01-01T00:00:00Z",
    );
    progress.counts.observed = 3;
    progress.counts.running = 2;
    progress.counts.starting = 1;

    assert!(
        compact_running_task_progress_for_service(&service, &[progress]).is_none(),
        "partial compact progress lacks enough detail for status output"
    );
}

/// Deploying specs with persisted prior-generation state must keep generation execution active.
#[test]
fn deploying_generation_requires_execution_for_redeploy_context() {
    let manifest_id = Uuid::new_v4();
    let tasks = vec![TaskTemplateSpecValue {
        name: "api".into(),
        execution_platform: Default::default(),
        isolation_mode: Default::default(),
        isolation_profile: None,
        execution: empty_service_execution("ghcr.io/demo/api:latest"),
        depends_on: Vec::new(),
        replicas: 1,
        readiness: None,
        public_port: None,
        public_protocol: None,
        public_source_cidrs: Vec::new(),
        public_ingress: Default::default(),
        placement_preferences: Vec::new(),
        autoscale: None,
    }];

    let previous = ServiceSpecValue::new(
        Uuid::new_v4(),
        "manifest-v1",
        "demo-service",
        tasks.clone(),
        vec![Uuid::new_v4()],
    );
    let mut deploying = ServiceSpecValue::new(
        manifest_id,
        "manifest-v2",
        "demo-service",
        tasks,
        Vec::new(),
    );
    deploying.previous_generation = Some(ServicePreviousGeneration::from_service(&previous));
    deploying.set_status(ServiceStatus::Deploying);

    assert!(service_generation_requires_execution(&deploying));
}

/// Bound local volumes must keep their explicit placement target during fallback handling.
#[tokio::test(flavor = "current_thread")]
async fn bound_local_volume_requests_disable_target_fallback() {
    let test_registry = make_test_volume_registry().await;
    let network_registry = make_test_network_registry().await;
    let bound_node_id = Uuid::new_v4();
    let volume = make_local_volume_spec("pgdata", Some(bound_node_id));
    test_registry
        .registry
        .upsert_spec(volume.clone())
        .await
        .expect("persist volume spec");

    let request = make_volume_request(volume.id, &volume.name, Some(bound_node_id));
    let requires_pinned = requests_require_pinned_targets(
        &test_registry.registry,
        &network_registry.registry,
        &[request],
    )
    .expect("evaluate fallback policy");

    assert!(requires_pinned);
}

/// A replicated binding can move to another active copy through workload scheduling.
#[tokio::test(flavor = "current_thread")]
async fn bound_replicated_volume_requests_allow_target_fallback() {
    let test_registry = make_test_volume_registry().await;
    let network_registry = make_test_network_registry().await;
    let bound_node_id = Uuid::new_v4();
    let volume = make_replicated_volume_spec("replicated-data", bound_node_id);
    test_registry
        .registry
        .upsert_spec(volume.clone())
        .await
        .expect("persist replicated volume spec");

    let request = make_volume_request(volume.id, &volume.name, Some(bound_node_id));
    let requires_pinned = requests_require_pinned_targets(
        &test_registry.registry,
        &network_registry.registry,
        &[request],
    )
    .expect("evaluate fallback policy");

    assert!(!requires_pinned);
}

/// Replicated bindings remain movable while a bound local volume remains a hard target.
#[tokio::test(flavor = "current_thread")]
async fn only_bound_local_volumes_override_service_slot_targets() {
    let test_registry = make_test_volume_registry().await;
    let old_writer = Uuid::new_v4();
    let local_node = Uuid::new_v4();
    let replicated = make_replicated_volume_spec("replicated-data", old_writer);
    let local = make_local_volume_spec("local-data", Some(local_node));
    test_registry
        .registry
        .upsert_spec(replicated.clone())
        .await
        .expect("persist replicated volume spec");
    test_registry
        .registry
        .upsert_spec(local.clone())
        .await
        .expect("persist local volume spec");

    let replicated_mount = WorkloadVolumeMount {
        volume_id: replicated.id,
        volume_name: replicated.name.clone(),
        target: "/replicated".to_string(),
        read_only: false,
    };
    assert_eq!(
        resolve_template_volume_target(
            &test_registry.registry,
            std::slice::from_ref(&replicated_mount)
        )
        .expect("resolve replicated placement"),
        None
    );

    let local_mount = WorkloadVolumeMount {
        volume_id: local.id,
        volume_name: local.name.clone(),
        target: "/local".to_string(),
        read_only: false,
    };
    assert_eq!(
        resolve_template_volume_target(&test_registry.registry, &[replicated_mount, local_mount],)
            .expect("resolve mixed placement"),
        Some(local_node)
    );
}

/// Unbound local volumes may still use the generic target-clearing fallback path.
#[tokio::test(flavor = "current_thread")]
async fn unbound_local_volume_requests_allow_target_fallback() {
    let test_registry = make_test_volume_registry().await;
    let network_registry = make_test_network_registry().await;
    let target_node = Uuid::new_v4();
    let volume = make_local_volume_spec("cache", None);
    test_registry
        .registry
        .upsert_spec(volume.clone())
        .await
        .expect("persist volume spec");

    let request = make_volume_request(volume.id, &volume.name, Some(target_node));
    let requires_pinned = requests_require_pinned_targets(
        &test_registry.registry,
        &network_registry.registry,
        &[request],
    )
    .expect("evaluate fallback policy");

    assert!(!requires_pinned);
}

/// Targeted bridge-network requests must keep the target during fallback handling.
#[tokio::test(flavor = "current_thread")]
async fn bridge_network_requests_disable_target_fallback() {
    let volume_registry = make_test_volume_registry().await;
    let network_registry = make_test_network_registry().await;
    let bridge = make_bridge_network_spec("local-app");
    network_registry
        .registry
        .upsert_spec(bridge.clone())
        .await
        .expect("persist bridge network");

    let mut request = make_request(Some(Uuid::new_v4()));
    request.execution.networks = vec![bridge.id];
    let requires_pinned = requests_require_pinned_targets(
        &volume_registry.registry,
        &network_registry.registry,
        &[request],
    )
    .expect("evaluate fallback policy");

    assert!(requires_pinned);
}

/// Multi-target rollout batches should keep deterministic spread instead of dropping targets.
#[test]
fn multi_target_batches_disable_untargeted_fallback() {
    let node_a = Uuid::from_bytes([1u8; 16]);
    let node_b = Uuid::from_bytes([2u8; 16]);

    assert!(!allow_untargeted_fallback(&[
        make_request(Some(node_a)),
        make_request(Some(node_b)),
    ]));
}

/// Single-target batches can still fall back to generic placement when needed.
#[test]
fn single_target_batches_allow_untargeted_fallback() {
    let node_a = Uuid::from_bytes([1u8; 16]);

    assert!(allow_untargeted_fallback(&[
        make_request(Some(node_a)),
        make_request(Some(node_a)),
    ]));
}
