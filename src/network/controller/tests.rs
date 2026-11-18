use super::{NetworkController, collect_orphaned_network_suffixes, is_managed_overlay_link_name};
use crate::ingress::types::IngressPoolSpecDraft;
use crate::network::types::{
    NetworkDriver, NetworkLocalRealizationState, NetworkPeerState, NetworkPeerStateValue,
    NetworkRealizationPolicy, NetworkSpecDraft, NetworkSpecValue, NetworkStatus,
};
use crate::network::wireguard::WireGuardUnderlayState;
use crate::runtime::set::RuntimeSet;
use crate::runtime::testing::{IN_MEMORY_RUNTIME_BACKEND_KIND, new_in_memory_runtime_backend};
use crate::runtime::types::RuntimeSupportProfile;
use crate::scheduler::placement::{
    PlacementConstraint, PlacementConstraintSelector, PlacementNode, PlacementPolicy,
    PlacementStrategy,
};
use crate::server::headless::{HeadlessConfig, HeadlessNode};
use crate::services::types::{
    PublicIngressPolicy, ServiceSpecValue, ServiceStatus, TaskTemplateNetworkRequirement,
    TaskTemplateSpecValue,
};
use crate::topology::peers::{
    NodeReadiness, PeerLabel, PeerLabelState, PeerMembership, PeerSchedulingState, PeerValue,
};
use crate::workload::types::ExecutionSpec;
use anyhow::Context;
use aya::{programs::ProgramError, sys::SyscallError};
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

fn make_syscall_error(errno: i32) -> SyscallError {
    SyscallError {
        call: "bpf_link_create",
        io_error: std::io::Error::from_raw_os_error(errno),
    }
}

fn test_network_spec(name: &str, realization: NetworkRealizationPolicy) -> NetworkSpecValue {
    NetworkSpecValue::new_with_realization(
        NetworkSpecDraft {
            name: name.to_string(),
            description: String::new(),
            driver: NetworkDriver::Vxlan,
            subnet_cidr: "10.42.0.0/24".to_string(),
            vni: 0,
            mtu: 0,
            sealed: false,
            bpf_programs: Vec::new(),
        },
        realization,
    )
}

fn test_ingress_pool(name: &str, min_nodes: u16, max_nodes: Option<u16>) -> IngressPoolSpecDraft {
    IngressPoolSpecDraft {
        name: name.to_string(),
        min_nodes,
        max_nodes,
        placement: PlacementPolicy {
            constraints: vec![
                PlacementConstraint::eq(
                    PlacementConstraintSelector::node_label("mantissa.io/ingress"),
                    name,
                )
                .expect("valid ingress label constraint"),
            ],
            strategy: PlacementStrategy::Spread,
        },
        spread_by: None,
    }
}

fn test_placement_node(node_id: Uuid, hostname: &str, ingress_pool: &str) -> PlacementNode {
    PlacementNode::new(
        node_id,
        hostname,
        format!("10.0.0.{}:6578", hostname.trim_start_matches("node-")),
        "linux",
        "x86_64",
        vec![PeerLabel {
            key: "mantissa.io/ingress".to_string(),
            value: ingress_pool.to_string(),
        }],
    )
}

fn test_peer_value(
    peer_id: Uuid,
    schedulable: bool,
    ready: bool,
    active: bool,
) -> (Uuid, PeerValue) {
    let mut scheduling = PeerSchedulingState::schedulable_default(peer_id);
    scheduling.schedulable = schedulable;
    (
        peer_id,
        PeerValue {
            address: format!("inproc://{peer_id}"),
            hostname: format!("node-{peer_id}"),
            platform_os: "linux".to_string(),
            platform_arch: "amd64".to_string(),
            noise_static_pub: [1u8; 32],
            signing_pub: [2u8; 32],
            identity_sig: vec![3u8; 64],
            wireguard: None,
            replicated_volumes: Default::default(),
            scheduling,
            readiness: if ready {
                NodeReadiness::ready(peer_id, 1)
            } else {
                NodeReadiness::syncing(peer_id, 1)
            },
            labels: PeerLabelState::default(),
            runtime_support: RuntimeSupportProfile::default(),
            root_schema: crate::cluster::RootSchemaInfo::default(),
            membership: if active {
                PeerMembership::active(1)
            } else {
                PeerMembership::left(2)
            },
        },
    )
}

fn service_with_ingress_pool(network_id: Uuid, pool: &str) -> ServiceSpecValue {
    ServiceSpecValue::new(
        Uuid::new_v4(),
        "ingress-demo",
        "ingress-demo",
        vec![TaskTemplateSpecValue {
            name: "api".to_string(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: ExecutionSpec {
                resolved_execution: None,
                sandbox_policy: None,
                image: "ghcr.io/demo/api:latest".to_string(),
                command: Vec::new(),
                tty: false,
                cpu_millis: 100,
                memory_bytes: 128 * 1024 * 1024,
                gpu_count: 0,
                restart_policy: None,
                termination_grace_period_secs: None,
                pre_stop_command: None,
                liveness: None,
                env: Vec::new(),
                registry_auth: None,
                secret_files: Vec::new(),
                volumes: Vec::new(),
                networks: vec![TaskTemplateNetworkRequirement::new("frontend", network_id)],
                ports: Vec::new(),
                placement: PlacementPolicy::default(),
            },
            depends_on: Vec::new(),
            replicas: 1,
            readiness: None,
            public_port: Some(8080),
            public_protocol: None,
            public_ingress: PublicIngressPolicy::IngressPool {
                pool: pool.to_string(),
            },
            placement_preferences: Vec::new(),
            autoscale: None,
        }],
        Vec::new(),
    )
}

#[test]
fn all_nodes_network_specs_have_synthetic_local_realization_demand() {
    let spec = test_network_spec("all-nodes", NetworkRealizationPolicy::AllNodes);
    let local_demand = HashSet::new();

    assert!(
        NetworkController::spec_has_local_realization_demand(&spec, &local_demand),
        "all_nodes specs should be locally demanded even without attachments"
    );
}

#[test]
fn on_demand_network_specs_require_explicit_local_realization_demand() {
    let spec = test_network_spec("on-demand", NetworkRealizationPolicy::OnDemand);
    let empty_demand = HashSet::new();
    assert!(
        !NetworkController::spec_has_local_realization_demand(&spec, &empty_demand),
        "on_demand specs without local references must stay cold"
    );

    let local_demand = HashSet::from([spec.id]);
    assert!(
        NetworkController::spec_has_local_realization_demand(&spec, &local_demand),
        "on_demand specs should realize when local workload or ingress demand exists"
    );
}

#[test]
fn local_realization_state_observes_cold_on_demand_spec_without_writing_peer_row() {
    let spec = test_network_spec("observed", NetworkRealizationPolicy::OnDemand);

    let state = NetworkController::derive_local_realization_state(true, None, false, false, true);

    assert_eq!(state, NetworkLocalRealizationState::Observed);
    assert!(
        !NetworkController::spec_has_local_realization_demand(&spec, &HashSet::new()),
        "cold on_demand specs should remain observed-only until local demand exists"
    );
}

#[test]
fn local_realization_state_configures_when_demand_exists_before_peer_row() {
    let state = NetworkController::derive_local_realization_state(true, None, true, false, true);

    assert_eq!(state, NetworkLocalRealizationState::Configuring);
}

#[test]
fn local_realization_state_requires_active_dataplane_for_ready() {
    let network_id = Uuid::new_v4();
    let peer_id = Uuid::new_v4();
    let peer =
        NetworkPeerStateValue::new(network_id, peer_id, "local", NetworkPeerState::Ready, None);

    assert_eq!(
        NetworkController::derive_local_realization_state(true, Some(&peer), true, false, true),
        NetworkLocalRealizationState::Configuring,
        "a stale ready peer row without active local dataplane should not be treated as ready"
    );
    assert_eq!(
        NetworkController::derive_local_realization_state(true, Some(&peer), true, true, true),
        NetworkLocalRealizationState::Ready
    );
}

#[test]
fn local_realization_state_requires_wireguard_gate_for_ready() {
    let network_id = Uuid::new_v4();
    let peer_id = Uuid::new_v4();
    let peer =
        NetworkPeerStateValue::new(network_id, peer_id, "local", NetworkPeerState::Ready, None);

    assert_eq!(
        NetworkController::derive_local_realization_state(true, Some(&peer), true, true, false),
        NetworkLocalRealizationState::Configuring,
        "a ready peer row should not report ready while local WireGuard still blocks admission"
    );
}

#[test]
fn local_realization_state_reports_missing_spec_without_observed_row() {
    assert_eq!(
        NetworkController::derive_local_realization_state(false, None, false, false, true),
        NetworkLocalRealizationState::MissingSpec
    );
}

#[test]
fn local_realization_state_preserves_peer_error() {
    let network_id = Uuid::new_v4();
    let peer_id = Uuid::new_v4();
    let peer = NetworkPeerStateValue::new(
        network_id,
        peer_id,
        "local",
        NetworkPeerState::Configuring,
        Some("wireguard underlay not ready".to_string()),
    );

    assert_eq!(
        NetworkController::derive_local_realization_state(true, Some(&peer), true, false, true),
        NetworkLocalRealizationState::Error
    );
}

#[test]
fn wireguard_gate_blocks_ready_for_required_inactive_underlay() {
    let spec = test_network_spec("wireguard-gate", NetworkRealizationPolicy::OnDemand);
    let blocked = WireGuardUnderlayState {
        required_peer_count: 1,
        underlay_active: false,
        ..Default::default()
    };
    let ready = WireGuardUnderlayState {
        required_peer_count: 1,
        underlay_active: true,
        ..Default::default()
    };

    assert!(
        !NetworkController::wireguard_gate_allows_local_ready_with_config(&spec, &blocked, true)
    );
    assert!(NetworkController::wireguard_gate_allows_local_ready_with_config(&spec, &ready, true));
    assert!(
        NetworkController::wireguard_gate_allows_local_ready_with_config(&spec, &blocked, false)
    );
}

#[test]
fn wireguard_underlay_not_ready_error_is_configuring_not_failure() {
    let waiting =
        anyhow::anyhow!("wireguard underlay required for 2 scoped peers but is not ready yet");
    let wrapped = waiting.context("ensure bpf programs after underlay selection");
    let real_failure = anyhow::anyhow!("wireguard underlay reconcile failed: permission denied");

    assert!(NetworkController::is_wireguard_underlay_not_ready(&wrapped));
    assert!(!NetworkController::is_wireguard_underlay_not_ready(
        &real_failure
    ));
}

#[test]
fn successful_reconcile_promotes_pending_spec_status_to_ready() {
    let mut spec = test_network_spec("pending", NetworkRealizationPolicy::AllNodes);

    assert!(NetworkController::promote_spec_status_after_reconcile(
        &mut spec
    ));
    assert_eq!(spec.status, NetworkStatus::Ready);
}

#[test]
fn successful_reconcile_preserves_non_pending_spec_status() {
    let mut ready = test_network_spec("ready", NetworkRealizationPolicy::AllNodes);
    ready.set_status(NetworkStatus::Ready);
    let mut deleted = test_network_spec("deleted", NetworkRealizationPolicy::AllNodes);
    deleted.mark_deleted();

    assert!(!NetworkController::promote_spec_status_after_reconcile(
        &mut ready
    ));
    assert_eq!(ready.status, NetworkStatus::Ready);
    assert!(!NetworkController::promote_spec_status_after_reconcile(
        &mut deleted
    ));
    assert_eq!(deleted.status, NetworkStatus::Deleted);
}

/// Starts a real controller with background actors stopped so tests control each spec write.
async fn stopped_network_node() -> Box<HeadlessNode> {
    let mut node = HeadlessNode::new_with_config(HeadlessConfig {
        runtime_set: Some(RuntimeSet::singleton(
            IN_MEMORY_RUNTIME_BACKEND_KIND,
            new_in_memory_runtime_backend(),
        )),
        ..Default::default()
    })
    .await
    .expect("start in-memory node");
    node.stop_runtime_background_tasks_for_test().await;

    node
}

/// Normalizing an older snapshot must preserve a deletion or user update saved after it was read.
#[tokio::test(flavor = "current_thread")]
async fn stale_network_normalization_preserves_concurrent_changes() {
    tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = stopped_network_node().await;

            for deleted in [true, false] {
                let name = if deleted { "deleted" } else { "updated" };
                let mut spec = test_network_spec(name, NetworkRealizationPolicy::AllNodes);
                spec.set_status(NetworkStatus::Ready);
                node.registries
                    .networks
                    .upsert_spec(spec.clone())
                    .await
                    .unwrap();
                let observed = node.registries.networks.get_spec(spec.id).unwrap().unwrap();

                let mut current = observed.clone();
                if deleted {
                    current.mark_deleted();
                } else {
                    current.mtu = 1300;
                    current.vni = 1234;
                    current.description = "newer user settings".to_string();
                    current.sealed = true;
                }
                node.registries.networks.upsert_spec(current).await.unwrap();
                let expected = node.registries.networks.get_spec(spec.id).unwrap();

                let result = node.controllers.networks.reconcile_network(observed).await;

                assert_eq!(
                    node.registries.networks.get_spec(spec.id).unwrap(),
                    expected
                );
                assert!(result.is_ok(), "outdated reconciliation should be skipped");
                assert_eq!(
                    node.registries
                        .networks
                        .list_specs()
                        .unwrap()
                        .into_iter()
                        .find(|value| value.id == spec.id),
                    expected,
                );

                assert!(
                    node.registries
                        .networks
                        .list_peer_states(Some(spec.id))
                        .unwrap()
                        .is_empty()
                );
                assert!(
                    !node
                        .controllers
                        .networks
                        .inner
                        .active_networks
                        .lock()
                        .await
                        .contains(&spec.id)
                );
                assert!(
                    node.controllers
                        .networks
                        .inner
                        .pending_specs
                        .lock()
                        .await
                        .contains(&spec.id)
                );
            }
        }))
        .await;
}

/// Ready promotion must use the reconciled snapshot rather than accepting newer pending intent.
#[tokio::test(flavor = "current_thread")]
async fn stale_ready_promotion_preserves_concurrent_changes() {
    tokio::task::LocalSet::new()
        .run_until(Box::pin(async {
            let node = stopped_network_node().await;

            for deleted in [true, false] {
                let name = if deleted { "deleted" } else { "updated" };
                let spec = test_network_spec(name, NetworkRealizationPolicy::AllNodes);
                node.registries
                    .networks
                    .upsert_spec(spec.clone())
                    .await
                    .unwrap();
                let observed = node.registries.networks.get_spec(spec.id).unwrap().unwrap();

                let mut current = observed.clone();
                if deleted {
                    current.mark_deleted();
                } else {
                    current.mtu = 1300;
                    current.description = "newer pending user settings".to_string();
                }
                node.registries.networks.upsert_spec(current).await.unwrap();
                let expected = node.registries.networks.get_spec(spec.id).unwrap();

                node.controllers
                    .networks
                    .mark_spec_ready_after_reconcile(observed)
                    .await
                    .unwrap();

                assert_eq!(
                    node.registries.networks.get_spec(spec.id).unwrap(),
                    expected
                );
                assert!(
                    node.controllers
                        .networks
                        .inner
                        .pending_specs
                        .lock()
                        .await
                        .contains(&spec.id)
                );
            }
        }))
        .await;
}

#[test]
fn all_nodes_wireguard_scope_includes_visible_ready_peers() {
    let local_node_id = Uuid::new_v4();
    let ready_peer = Uuid::new_v4();
    let syncing_peer = Uuid::new_v4();
    let drained_peer = Uuid::new_v4();
    let left_peer = Uuid::new_v4();
    let all_nodes = test_network_spec("all-nodes", NetworkRealizationPolicy::AllNodes);
    let on_demand = test_network_spec("on-demand", NetworkRealizationPolicy::OnDemand);
    let peers = vec![
        test_peer_value(local_node_id, true, true, true),
        test_peer_value(ready_peer, true, true, true),
        test_peer_value(syncing_peer, true, false, true),
        test_peer_value(drained_peer, false, true, true),
        test_peer_value(left_peer, true, true, false),
    ];

    let scope =
        NetworkController::all_nodes_wireguard_scope_peers(&[all_nodes], &peers, local_node_id);

    assert_eq!(scope, HashSet::from([ready_peer, drained_peer]));
    assert!(
        NetworkController::all_nodes_wireguard_scope_peers(&[on_demand], &peers, local_node_id)
            .is_empty()
    );
}

#[test]
fn all_nodes_wireguard_scope_excludes_peers_when_local_node_left() {
    let local_node_id = Uuid::new_v4();
    let ready_peer = Uuid::new_v4();
    let all_nodes = test_network_spec("all-nodes", NetworkRealizationPolicy::AllNodes);
    let peers = vec![
        test_peer_value(local_node_id, true, true, false),
        test_peer_value(ready_peer, true, true, true),
    ];

    let scope =
        NetworkController::all_nodes_wireguard_scope_peers(&[all_nodes], &peers, local_node_id);

    assert!(scope.is_empty());
}

#[test]
fn ingress_pool_network_demand_includes_ready_selected_local_node() {
    let network_id = Uuid::new_v4();
    let local_node = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let service = service_with_ingress_pool(network_id, "public-web");
    let pool = test_ingress_pool("public-web", 1, Some(1))
        .into_value()
        .expect("valid ingress pool");
    let pool_networks = NetworkController::referenced_ingress_pool_networks(&[service]);
    let pools = HashMap::from([("public-web".to_string(), pool)]);
    let candidates = vec![
        test_placement_node(local_node, "node-1", "public-web"),
        test_placement_node(remote_node, "node-2", "public-web"),
    ];

    let demand = NetworkController::collect_ingress_pool_network_demand(
        &pool_networks,
        &pools,
        &candidates,
        local_node,
    );

    assert_eq!(
        demand,
        HashSet::from([network_id]),
        "selected ready ingress pool nodes should demand the service network"
    );
}

#[test]
fn ingress_pool_network_demand_excludes_unselected_local_node() {
    let network_id = Uuid::new_v4();
    let local_node = Uuid::new_v4();
    let remote_node = Uuid::new_v4();
    let service = service_with_ingress_pool(network_id, "public-web");
    let pool = test_ingress_pool("public-web", 1, Some(1))
        .into_value()
        .expect("valid ingress pool");
    let pool_networks = NetworkController::referenced_ingress_pool_networks(&[service]);
    let pools = HashMap::from([("public-web".to_string(), pool)]);
    let candidates = vec![
        test_placement_node(remote_node, "node-1", "public-web"),
        test_placement_node(local_node, "node-2", "public-web"),
    ];

    let demand = NetworkController::collect_ingress_pool_network_demand(
        &pool_networks,
        &pools,
        &candidates,
        local_node,
    );

    assert!(
        demand.is_empty(),
        "unselected ingress pool nodes should not realize the service network"
    );
}

#[test]
fn ingress_pool_network_demand_waits_for_pool_readiness() {
    let network_id = Uuid::new_v4();
    let local_node = Uuid::new_v4();
    let service = service_with_ingress_pool(network_id, "public-web");
    let pool = test_ingress_pool("public-web", 2, None)
        .into_value()
        .expect("valid ingress pool");
    let pool_networks = NetworkController::referenced_ingress_pool_networks(&[service]);
    let pools = HashMap::from([("public-web".to_string(), pool)]);
    let candidates = vec![test_placement_node(local_node, "node-1", "public-web")];

    let demand = NetworkController::collect_ingress_pool_network_demand(
        &pool_networks,
        &pools,
        &candidates,
        local_node,
    );

    assert!(
        demand.is_empty(),
        "underfilled ingress pools should not realize service networks"
    );
}

#[test]
fn ingress_pool_network_demand_ignores_stopped_services() {
    let network_id = Uuid::new_v4();
    let mut service = service_with_ingress_pool(network_id, "public-web");
    service.set_status(ServiceStatus::Stopped);

    let pool_networks = NetworkController::referenced_ingress_pool_networks(&[service]);

    assert!(
        pool_networks.is_empty(),
        "stopped services should not keep ingress pool networks realized"
    );
}

#[test]
fn detects_syscall_conflict_directly() {
    let err = Err::<(), _>(make_syscall_error(libc::EEXIST))
        .context("attach xdp")
        .unwrap_err();
    assert!(
        NetworkController::is_bpf_link_conflict(&err),
        "expected syscall conflict to be detected"
    );
}

#[test]
fn detects_syscall_conflict_wrapped_in_program_error() {
    let program_err: ProgramError = make_syscall_error(libc::EEXIST).into();
    let err = Err::<(), _>(program_err).context("attach xdp").unwrap_err();
    assert!(
        NetworkController::is_bpf_link_conflict(&err),
        "expected program error conflict to be detected"
    );
}

#[test]
fn detects_xdp_busy_conflict_directly() {
    let err = Err::<(), _>(make_syscall_error(libc::EBUSY))
        .context("attach xdp")
        .unwrap_err();
    assert!(
        NetworkController::is_bpf_link_conflict(&err),
        "expected xdp busy conflict to be detected"
    );
}

#[test]
fn detects_xdp_busy_conflict_wrapped_in_program_error() {
    let program_err: ProgramError = make_syscall_error(libc::EBUSY).into();
    let err = Err::<(), _>(program_err).context("attach xdp").unwrap_err();
    assert!(
        NetworkController::is_bpf_link_conflict(&err),
        "expected wrapped xdp busy conflict to be detected"
    );
}

#[test]
fn collects_only_orphaned_managed_network_suffixes() {
    let live =
        Uuid::parse_str("21523dac-bdaa-6cf5-359f-57139c6464a8").expect("valid live network id");
    let desired = HashSet::from([live]);
    let suffixes = collect_orphaned_network_suffixes(
        &desired,
        [
            "mnhost-21523dac",
            "mnhp-21523dac",
            "mvx-21523dac",
            "mnt-br-21523dac",
            "mnhost-b3d339cd",
            "mnt-br-b3d339cd",
            "mvx-b3d339cd",
            "mnhp-b3d339cd",
            "docker0",
            "mnhost-nothexzz",
        ],
    );

    assert_eq!(
        suffixes,
        vec!["b3d339cd".to_string()],
        "only managed suffixes that are absent from desired network ids should be collected"
    );
}

#[test]
fn identifies_all_managed_overlay_link_names() {
    assert!(is_managed_overlay_link_name("mvx-21523dac"));
    assert!(is_managed_overlay_link_name("mnt-br-21523dac"));
    assert!(is_managed_overlay_link_name("mnhost-21523dac"));
    assert!(is_managed_overlay_link_name("mnhp-21523dac"));
    assert!(is_managed_overlay_link_name("mnth-21523dac"));
    assert!(is_managed_overlay_link_name("mntc-21523dac"));
    assert!(!is_managed_overlay_link_name("eth0"));
    assert!(!is_managed_overlay_link_name("docker0"));
}
