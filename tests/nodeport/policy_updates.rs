use super::{
    CLIENT_IP, NODEPORT_HTTP_PORT, NODEPORT_HTTP_REMAP_PORT, PUBLIC_IP, SECOND_ALLOWED_IP,
    TEST_CHILD, connect_external_client, connect_from, get_from_external_client, ingress_endpoints,
    isolate_publisher, read_http_reply, start_ipv4_publisher,
};
use crate::common;
use crate::common::convergence::wait_until;
use crate::common::privileged_networking::{
    create_nodeport_network, create_privileged_node, delete_privileged_network,
    privileged_test_network, privileged_test_subnet, run_isolated_privileged_test,
};
use crate::{
    enable_forwarding, privileged_nodeport_artifact_dir, privileged_nodeport_task_template,
    remove_service_via_rpc, wait_for_service_status,
};
use aya::maps::MapData;
use mantissa::network::claims::{AddressRegistry, ServiceVip};
use mantissa::network::lb::BpfLoadBalancer;
use mantissa::network::nodeport::{
    NodePortManifest, NodePortMapping, NodePortProtocol, NodePortPublication, NodePortRuntimeState,
    NodePortSelector,
};
use mantissa::network::types::{NetworkSpecValue, NetworkStatus};
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{ServiceSpecValue, ServiceStatus, TaskTemplateSpecValue};
use nlink::netlink::namespace::Netns;
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener};
use std::os::fd::{AsFd, AsRawFd};
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

const WAIT: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(100);

enum RefreshFailure {
    OverlayVips,
    NodePortBackends,
    ReadOnlySourceRules,
}

impl RefreshFailure {
    /// Interrupt the chosen refresh step and return the diagnostic that identifies it.
    fn apply(self, network_id: Uuid) -> (Option<UnreadablePin>, &'static str) {
        let root = Path::new("/sys/fs/bpf/mantissa");
        match self {
            RefreshFailure::OverlayVips => (
                Some(UnreadablePin::hide_ipv6_vip_map(network_id)),
                "read VIP map",
            ),
            RefreshFailure::NodePortBackends => {
                let pin = root.join("nodeport/NODEPORT_BACKENDS");
                (
                    Some(UnreadablePin::create(pin)),
                    "open NodePort backend table index",
                )
            }
            RefreshFailure::ReadOnlySourceRules => {
                freeze_source_rules(&root.join("nodeport/NODEPORT_SOURCE_RULES"));
                (None, "remove NodePort source rule")
            }
        }
    }
}

/// Keep the maps in use by the packet hooks while making the publisher's map lookup fail.
/// Restoring the pin allows the publisher to retry against the same kernel state.
struct UnreadablePin {
    path: PathBuf,
    original: Option<PathBuf>,
}

impl UnreadablePin {
    /// Discovery scans both families before publishing. Hiding the IPv6 VIP pin stops
    /// that refresh while the IPv4 backend tables and packet hooks remain available.
    fn hide_ipv6_vip_map(network: Uuid) -> Self {
        let pin = Path::new("/sys/fs/bpf/mantissa")
            .join(network.to_string())
            .join("LB_VIPS_V6");
        Self::create(pin)
    }

    /// Put a directory at the pin path inside the test's private bpffs mount.
    fn create(path: PathBuf) -> Self {
        let original = path.exists().then(|| path.with_file_name("saved_map"));
        if let Some(saved) = &original {
            std::fs::rename(&path, saved).expect("save the live map");
        }
        std::fs::create_dir(&path).expect("make the pin unreadable as a map");

        Self { path, original }
    }

    /// Return the pin to the state the publisher saw before the failed deployment.
    fn restore(self) {
        std::fs::remove_dir(&self.path).expect("remove the test directory");
        if let Some(saved) = self.original {
            std::fs::rename(saved, self.path).expect("restore the forwarding map");
        }
    }
}

/// Make the kernel reject writes through the publisher's existing rule map descriptor.
/// The old rule stays in the map, so this test exercises withdrawal through socket ownership.
fn freeze_source_rules(pin: &Path) {
    const BPF_MAP_FREEZE: libc::c_uint = 22;
    let map = MapData::from_pin(pin).expect("open the live source rules");
    let map_fd = map.fd().as_fd().as_raw_fd() as u32;

    // BPF_MAP_FREEZE reads only the map descriptor from its attribute buffer.
    let result =
        unsafe { libc::syscall(libc::SYS_bpf, BPF_MAP_FREEZE, &map_fd, size_of_val(&map_fd)) };
    assert_eq!(
        result,
        0,
        "freeze the source rules: {}",
        io::Error::last_os_error()
    );
}

/// Create the IPv4 overlay shared by the services in a publication refresh.
async fn create_service_network(node: &HeadlessNode) -> NetworkSpecValue {
    create_nodeport_network(
        node,
        privileged_test_network(
            "public-services",
            "NodePort publication refreshes",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await
}

/// Deploy an HTTP service and confirm that its source rule admits the external client.
async fn deploy_service(
    node: &HeadlessNode,
    client: &Netns,
    network: Uuid,
    name: &str,
    port: u16,
) -> (Uuid, TaskTemplateSpecValue) {
    let services = &node.controllers.services;
    let mut template =
        privileged_nodeport_task_template(network, "echo", name, NODEPORT_HTTP_PORT, port);
    template.public_source_cidrs =
        vec![format!("{CLIENT_IP}/32"), format!("{SECOND_ALLOWED_IP}/32")];
    let id = services
        .submit_deployment(Uuid::new_v4(), name, name, vec![template.clone()])
        .await
        .expect("deploy the service with both client addresses");

    assert!(
        wait_for_service_status(services, id, ServiceStatus::Running, WAIT).await,
        "{name} should finish deploying before the refresh"
    );

    let address = SocketAddr::from((PUBLIC_IP, port));
    assert!(
        wait_until(WAIT, POLL, || async {
            get_from_external_client(client, CLIENT_IP.into(), address)
                .is_ok_and(|reply| reply.contains(name))
        })
        .await,
        "{name} should answer external requests on {address} before the refresh"
    );

    (id, template)
}

/// Keep both packet hooks live while making a map unavailable to the publisher. A service
/// whose grant was withdrawn must stop serving even if the old backend still answers.
async fn check_failed_tightening(test_name: &str, failure: RefreshFailure) {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(test_name, TEST_CHILD);
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_service_network(&node).await;

    let (payments, mut template) =
        deploy_service(&node, &client, network.id, "payments", NODEPORT_HTTP_PORT).await;
    let (reports, _) = deploy_service(
        &node,
        &client,
        network.id,
        "reports",
        NODEPORT_HTTP_REMAP_PORT,
    )
    .await;
    let payments_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_PORT));
    let reports_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_REMAP_PORT));

    let serves = |source, address, name: &str| {
        get_from_external_client(&client, source, address).is_ok_and(|reply| reply.contains(name))
    };
    let connection = client
        .run(|| connect_from(SocketAddr::from((CLIENT_IP, 0)), payments_address))
        .expect("enter the client namespace")
        .expect("establish a connection under the original rule");

    let (unreadable_pin, expected_error) = failure.apply(network.id);

    // Let any refresh that opened its maps before the fault finish under the old manifest.
    // The failed update must start while the publisher still serves the broader rule.
    node.controllers
        .networks
        .refresh_publication(network.id)
        .await;
    assert!(
        serves(CLIENT_IP.into(), payments_address, "payments"),
        "the old rule should still serve while its manifest is selected"
    );

    let new_manifest = Uuid::new_v4();
    template.public_source_cidrs = vec![format!("{SECOND_ALLOWED_IP}/32")];
    node.controllers
        .services
        .submit_deployment(new_manifest, "payments", "payments", vec![template])
        .await
        .expect("tighten the payments rule");
    node.controllers
        .networks
        .refresh_publication(network.id)
        .await;

    assert!(
        wait_until(WAIT, POLL, || async {
            ingress_endpoints(&node, payments, false)
                .await
                .expect("read the failed publication")
                .iter()
                .any(|endpoint| {
                    !endpoint.ready
                        && endpoint.applied_source_cidrs.is_none()
                        && endpoint
                            .detail
                            .as_deref()
                            .is_some_and(|detail| detail.contains(expected_error))
                })
        })
        .await,
        "payments should report the failed update and clear its applied rule: {:?}",
        ingress_endpoints(&node, payments, false).await
    );

    assert!(
        serves(CLIENT_IP.into(), reports_address, "reports"),
        "reports still has its selected rule"
    );

    let denied = get_from_external_client(&client, CLIENT_IP.into(), payments_address)
        .expect_err("the failed refresh must revoke the previous payments grant");
    assert!(
        matches!(
            denied.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::TimedOut | io::ErrorKind::ConnectionRefused)
        ),
        "a fresh connection from the removed range should be dropped or refused: {denied:#}"
    );
    assert!(
        read_http_reply(connection, payments_address).is_err(),
        "the old connection must also stop receiving payments replies"
    );

    if let Some(pin) = unreadable_pin {
        pin.restore();
        assert!(
            wait_until(WAIT, POLL, || async {
                ingress_endpoints(&node, payments, true)
                    .await
                    .expect("read the recovered publication")
                    .iter()
                    .any(|endpoint| endpoint.applied_manifest_id == Some(new_manifest))
            })
            .await,
            "a retry should publish the selected manifest"
        );
        assert!(
            serves(SECOND_ALLOWED_IP.into(), payments_address, "payments"),
            "the retained client should reach payments after recovery"
        );
    } else {
        // A frozen map stays read-only. Retrying the bind must leave the socket closed
        // while the old grant is still in the rule map.
        node.controllers
            .networks
            .refresh_publication(network.id)
            .await;
    }
    assert!(
        get_from_external_client(&client, CLIENT_IP.into(), payments_address).is_err(),
        "the retry must keep the removed client out"
    );

    for service in [payments, reports] {
        remove_service_via_rpc(&node.clients.cluster.services, service).await;
    }
    delete_privileged_network(&node, network.id).await;
}

local_test!(nodeport_revokes_the_old_rule_when_preparation_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_revokes_the_old_rule_when_preparation_fails",
        RefreshFailure::NodePortBackends,
    )
    .await;
});

local_test!(nodeport_revokes_the_old_rule_when_discovery_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_revokes_the_old_rule_when_discovery_fails",
        RefreshFailure::OverlayVips,
    )
    .await;
});

local_test!(nodeport_releases_the_socket_if_revocation_fails, {
    check_failed_tightening(
        "forwarding::policy_updates::nodeport_releases_the_socket_if_revocation_fails",
        RefreshFailure::ReadOnlySourceRules,
    )
    .await;
});

/// Use the same virtual address as discovery when replaying a publication request.
async fn service_vip(
    addresses: &AddressRegistry,
    network: &NetworkSpecValue,
    name: &str,
) -> ServiceVip {
    addresses
        .service(network, name)
        .await
        .expect("read the VIP registry")
        .expect("the published service should have a VIP")
}

/// Build the request that discovery would send for the service's selected deployment.
fn publication_request(
    node: &HeadlessNode,
    service_id: Uuid,
    port: u16,
    vip: IpAddr,
) -> NodePortMapping {
    let service = node
        .registries
        .services
        .get(service_id)
        .expect("read the service registry")
        .expect("the deployed service should exist");

    NodePortMapping {
        port,
        vip,
        vip_port: NODEPORT_HTTP_PORT,
        protocol: NodePortProtocol::Tcp,
        manifest: NodePortManifest {
            service_id,
            id: service.manifest_id,
            generation: service.service_epoch,
            source_cidrs: service.task_templates[0].public_source_cidrs.clone().into(),
        },
    }
}

// A first publication can wait for an address without hiding an invalid request
// for another socket on the same network.
local_test!(nodeport_reports_pending_source_per_socket, {
    let Some(_config) = enable_forwarding() else {
        return;
    };

    let mut node = create_privileged_node().await;
    node.stop_runtime_background_tasks_for_test().await;

    let network = Uuid::new_v4();
    let backend = privileged_nodeport_task_template(
        network,
        "echo",
        "echo",
        NODEPORT_HTTP_PORT,
        NODEPORT_HTTP_PORT,
    );
    let service = ServiceSpecValue::new(
        Uuid::new_v4(),
        "echo",
        "echo",
        vec![backend],
        vec![Uuid::new_v4()],
    );
    let service_id = service.id;
    let services = &node.registries.services;
    services
        .upsert(service)
        .await
        .expect("select the echo manifest");

    let request = publication_request(
        &node,
        service_id,
        NODEPORT_HTTP_PORT,
        [10, 42, 0, 10].into(),
    );
    let mut stale = request.clone();
    stale.port = NODEPORT_HTTP_REMAP_PORT;
    stale.manifest.id = Uuid::new_v4();

    let publisher = node.controllers.networks.nodeport_manager();
    let outcomes = publisher
        .sync_ports(network, &[request, stale], services)
        .await
        .expect("waiting for a source address should not fail the refresh");

    let current = NodePortSelector::new(NODEPORT_HTTP_PORT, NodePortProtocol::Tcp);
    let rejected = NodePortSelector::new(NODEPORT_HTTP_REMAP_PORT, NodePortProtocol::Tcp);
    assert!(
        matches!(outcomes[&current], Ok(NodePortPublication::AwaitingSource)),
        "the selected deployment should be waiting for its private address"
    );
    assert!(outcomes[&rejected].is_err(), "reject the stale manifest");
    assert_eq!(publisher.status().await.active_ports, 0);
});

// If the service stops during discovery, the queued refresh must withdraw the
// active socket without marking NodePort as degraded.
local_test!(nodeport_withdraws_a_service_stopped_during_refresh, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::policy_updates::nodeport_withdraws_a_service_stopped_during_refresh",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_service_network(&node).await;
    let (payments, _) =
        deploy_service(&node, &client, network.id, "payments", NODEPORT_HTTP_PORT).await;

    // Keep background discovery from withdrawing the port before the queued refresh runs.
    let guard = node
        .controllers
        .networks
        .pause_publication(network.id)
        .await
        .expect("pause discovery publication");
    let addresses = AddressRegistry::new(node.stores.network_addresses.clone());
    let vip = service_vip(&addresses, &network, "echo.payments").await;
    let request = publication_request(&node, payments, NODEPORT_HTTP_PORT, vip.address);

    remove_service_via_rpc(&node.clients.cluster.services, payments).await;

    let publisher = node.controllers.networks.nodeport_manager();
    let outcomes = publisher
        .sync_ports(network.id, &[request], &node.registries.services)
        .await
        .expect("refresh the port after payments stopped");

    let selector = NodePortSelector::new(NODEPORT_HTTP_PORT, NodePortProtocol::Tcp);
    assert!(
        matches!(outcomes[&selector], Ok(NodePortPublication::ServiceStopped)),
        "the queued request should be cancelled after the stop: {outcomes:?}"
    );

    let status = publisher.status().await;
    assert_eq!(status.state, NodePortRuntimeState::Pending);
    assert_eq!(status.last_error, None);
    assert_eq!(status.active_ports, 0);

    TcpListener::bind((PUBLIC_IP, NODEPORT_HTTP_PORT))
        .expect("the stopped service must release its public port");

    drop(guard);
    delete_privileged_network(&node, network.id).await;
});

// Keep a client connected to payments while the publisher loses the reports backend table.
local_test!(nodeport_isolates_a_missing_backend_table, {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(
            "forwarding::policy_updates::nodeport_isolates_a_missing_backend_table",
            TEST_CHILD,
        );
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("connect the client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_service_network(&node).await;

    let (payments, _) =
        deploy_service(&node, &client, network.id, "payments", NODEPORT_HTTP_PORT).await;
    let (reports, _) = deploy_service(
        &node,
        &client,
        network.id,
        "reports",
        NODEPORT_HTTP_REMAP_PORT,
    )
    .await;

    let payments_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_PORT));
    let reports_address = SocketAddr::from((PUBLIC_IP, NODEPORT_HTTP_REMAP_PORT));
    let serves = |address, name: &str| {
        get_from_external_client(&client, CLIENT_IP.into(), address)
            .is_ok_and(|reply| reply.contains(name))
    };
    let connection = client
        .run(|| connect_from(SocketAddr::from((CLIENT_IP, 0)), payments_address))
        .expect("enter the client namespace")
        .expect("establish the payments connection before the refresh");

    let addresses = AddressRegistry::new(node.stores.network_addresses.clone());
    let payments_vip = service_vip(&addresses, &network, "echo.payments").await;
    let reports_vip = service_vip(&addresses, &network, "echo.reports").await;
    let requests = [
        publication_request(&node, payments, NODEPORT_HTTP_PORT, payments_vip.address),
        publication_request(
            &node,
            reports,
            NODEPORT_HTTP_REMAP_PORT,
            reports_vip.address,
        ),
    ];
    let publisher = node.controllers.networks.nodeport_manager();
    let payments_selector = NodePortSelector::new(payments_address.port(), NodePortProtocol::Tcp);
    let reports_selector = NodePortSelector::new(reports_address.port(), NodePortProtocol::Tcp);

    // Keep the reports table absent until both sockets have been checked.
    let publication_guard = node
        .controllers
        .networks
        .pause_publication(network.id)
        .await
        .expect("pause discovery publication on the test network");
    BpfLoadBalancer::new()
        .expect("open the IPv4 load balancer")
        .sync_vip(network.id, reports_vip.address, reports_vip.mac, &[])
        .expect("withdraw the reports backend table");

    // The first failure withdraws an existing socket. A retry also has to release any
    // new reservation it made for reports while payments was still serving.
    let expected_error = format!("read backend table for VIP {}", reports_vip.address);
    for _ in 0..2 {
        let publications = publisher
            .sync_ports(network.id, &requests, &node.registries.services)
            .await
            .expect("the refresh should report a result for each socket");

        assert!(
            matches!(
                publications[&payments_selector],
                Ok(NodePortPublication::Installed { .. })
            ),
            "payments should remain published: {publications:?}"
        );
        let error = publications[&reports_selector]
            .as_ref()
            .expect_err("reports should fail publication");
        assert!(
            error.contains(&expected_error),
            "expected the reports backend table error, got {error}"
        );
        let _released_socket = TcpListener::bind(reports_address)
            .expect("the publisher should release the failed reports socket");
    }

    let reply = read_http_reply(connection, payments_address)
        .expect("receive a reply on the existing payments connection");
    assert!(
        reply.contains("payments"),
        "the existing client received {reply}"
    );
    assert!(
        serves(payments_address, "payments"),
        "a new client should still reach payments"
    );
    assert!(
        get_from_external_client(&client, CLIENT_IP.into(), reports_address).is_err(),
        "reports should refuse or drop new connections until it has a backend table"
    );

    drop(publication_guard);
    assert!(
        wait_until(WAIT, POLL, || async {
            let ready = ingress_endpoints(&node, reports, true)
                .await
                .expect("read the ready reports endpoints");
            !ready.is_empty() && serves(reports_address, "reports")
        })
        .await,
        "discovery should republish reports and serve the external client: {:?}",
        ingress_endpoints(&node, reports, false).await
    );

    for service in [payments, reports] {
        remove_service_via_rpc(&node.clients.cluster.services, service).await;
    }
    delete_privileged_network(&node, network.id).await;
});
