use super::*;
use crate::common::privileged_networking::{
    create_nodeport_network_with_block, run_isolated_privileged_test,
};
use futures::{FutureExt, StreamExt};
use mantissa::network::discovery::PublicEndpointSnapshot;
use mantissa::network::snat::bridge_interface;
use mantissa::network::types::NetworkStatus;
use nlink::netlink::{NetworkEvent, RtnetlinkGroup};
use nlink::{Connection, Route, TcHandle};

const TEST_CHILD: &str = "MANTISSA_NODEPORT_REPLY_HOOKS_TEST_CHILD";

/// Keep host connections from using an idle source address and release all
/// listening sockets when the test process exits, even if an assertion fails.
async fn isolated_publisher(test_name: &str) -> Option<(PrivilegedTestGuard, Connection<Route>)> {
    if std::env::var_os(TEST_CHILD).is_none() {
        privileged_nodeport_artifact_dir()?;
        run_isolated_privileged_test(test_name, TEST_CHILD);
        return None;
    }

    let route = forwarding::isolated_underlay()
        .await
        .expect("isolate the publisher");

    Some((enable_forwarding()?, route))
}

/// Read the kernel's reply filters. A missing link during replacement is
/// distinct from a link whose last filter has been detached.
async fn reply_filter_count(route: &Connection<Route>, network: Uuid) -> Option<usize> {
    let iface = bridge_interface(network);
    let filters = match route
        .get_filters_by_parent(iface.as_str(), TcHandle::CLSACT_EGRESS)
        .await
    {
        Ok(filters) => filters,
        Err(error) if error.is_not_found() => return None,
        Err(error) => panic!("list reply filters on {iface}: {error}"),
    };

    Some(
        filters
            .iter()
            .filter(|filter| filter.bpf_info().is_some())
            .count(),
    )
}

/// Check publication without sending traffic that would mark an idle address as used.
async fn wait_for_publication(
    node: &HeadlessNode,
    matches: impl Fn(&PublicEndpointSnapshot) -> bool,
) -> bool {
    let networks = &node.controllers.networks;
    wait_until(
        Duration::from_secs(60),
        Duration::from_millis(100),
        || async {
            networks
                .public_endpoint_snapshots()
                .await
                .iter()
                .any(&matches)
        },
    )
    .await
}

/// Publish one backend and wait for its response to cross the private reply hook.
async fn publish(node: &HeadlessNode, network: Uuid, name: &str, port: u16) -> Uuid {
    let service = deploy_privileged_nodeport_service(
        &node.controllers.services,
        name,
        network,
        name,
        NODEPORT_HTTP_PORT,
        port,
    )
    .await
    .expect("deploy the public service");
    let address = format!("127.0.0.1:{port}");
    assert!(
        wait_until(Duration::from_secs(60), Duration::from_millis(100), || {
            serves(&address, name)
        })
        .await,
        "{name} should answer HTTP on {address}"
    );
    service
}

/// Make the controller repair a private link lost while its service is published.
async fn remove_private_link(node: &HeadlessNode, route: &Connection<Route>, network: Uuid) {
    let iface = bridge_interface(network);
    route
        .del_link(iface.as_str())
        .await
        .expect("remove the old private link");
    node.controllers
        .networks
        .schedule_spec_change(network)
        .await;
}

/// Replace the private interface and read its source address once the service answers again.
async fn source_after_link_replacement(
    node: &HeadlessNode,
    route: &Connection<Route>,
    network: Uuid,
    service: &str,
    port: u16,
) -> IpAddr {
    remove_private_link(node, route, network).await;

    // Wait for the new link and reply hook before sending traffic. A request sent
    // through the old publication could turn the idle address into a used one.
    let address = format!("127.0.0.1:{port}");
    assert!(
        wait_until(
            Duration::from_secs(60),
            Duration::from_millis(100),
            || async {
                reply_filter_count(route, network).await == Some(1)
                    && serves(&address, service).await
            }
        )
        .await,
        "{service} should answer on the replacement link"
    );

    active_source_address(node, network)
        .await
        .expect("read the source address serving on the new link")
}

/// Verify that the publisher waits for delayed replies when it has no spare address.
/// Link events catch replacements created and removed between two status checks.
async fn check_exhausted_network(node: &HeadlessNode, route: &Connection<Route>, network: Uuid) {
    let monitor = Connection::<Route>::new().expect("open a link monitor");
    monitor
        .subscribe(&[RtnetlinkGroup::Link])
        .expect("subscribe to link changes");
    let mut events = monitor.events().await;

    remove_private_link(node, route, network).await;

    assert!(
        wait_for_publication(node, |endpoint| {
            endpoint.network_id == network
                && !endpoint.ready
                && endpoint.detail.as_deref().is_some_and(|detail| {
                    detail.contains("waiting for a private NodePort source address")
                })
        })
        .await,
        "the publisher should wait for its only used address to drain"
    );

    let iface = bridge_interface(network);
    let mut removed = false;
    while let Some(Some(event)) = events.next().now_or_never() {
        match event.expect("read link changes") {
            NetworkEvent::DelLink(link) if link.name_or("") == iface => removed = true,
            NetworkEvent::NewLink(link) if removed && link.name_or("") == iface => {
                panic!("{iface} was recreated without an available source address")
            }
            _ => {}
        }
    }

    assert!(removed, "the monitor should see the removal of {iface}");
}

// Payments has one idle address. Reports has served traffic and needs a spare address
// while the first one is reserved for delayed replies.
local_test!(
    nodeport_reuses_only_idle_source_addresses_after_link_replacement,
    {
        let Some((_config, route)) = isolated_publisher(
            "reply_hooks::nodeport_reuses_only_idle_source_addresses_after_link_replacement",
        )
        .await
        else {
            return;
        };
        let node = create_privileged_node().await;
        let create_overlay = |name, subnet, block: &str| {
            create_nodeport_network_with_block(
                &node,
                privileged_test_network(name, "", subnet, 1450, Vec::new()),
                block.to_owned(),
                NetworkStatus::Ready,
            )
        };
        let payments = create_overlay("payments", "10.218.84.0/24", "10.218.84.240/32")
            .await
            .id;
        let reports = create_overlay("reports", "10.218.85.0/24", "10.218.85.240/31")
            .await
            .id;
        let reports_service = publish(&node, reports, "reports", NODEPORT_HTTP_REMAP_PORT).await;
        let payments_service = deploy_privileged_nodeport_service(
            &node.controllers.services,
            "payments",
            payments,
            "payments",
            NODEPORT_HTTP_PORT,
            NODEPORT_HTTP_PORT,
        )
        .await
        .expect("deploy payments");

        assert!(
            wait_for_publication(&node, |endpoint| {
                endpoint.key.service_id == payments_service && endpoint.ready
            })
            .await,
            "payments should be published before replacing its link"
        );

        let original = active_source_address(&node, payments)
            .await
            .expect("read the idle payments address");
        let after_idle =
            source_after_link_replacement(&node, &route, payments, "payments", NODEPORT_HTTP_PORT)
                .await;
        assert_eq!(
            after_idle, original,
            "the idle address should be immediately reusable"
        );

        let used = active_source_address(&node, reports)
            .await
            .expect("read the reports address that served traffic");
        let after_traffic = source_after_link_replacement(
            &node,
            &route,
            reports,
            "reports",
            NODEPORT_HTTP_REMAP_PORT,
        )
        .await;
        assert_ne!(
            after_traffic, used,
            "the used address must stay reserved for delayed replies"
        );

        let payments_address = format!("127.0.0.1:{NODEPORT_HTTP_PORT}");
        assert!(
            serves(&payments_address, "payments").await,
            "payments should continue serving when the reports link changes"
        );

        check_exhausted_network(&node, &route, payments).await;

        remove_service_via_rpc(&node.clients.cluster.services, payments_service).await;
        remove_service_via_rpc(&node.clients.cluster.services, reports_service).await;
        delete_privileged_network(&node, payments).await;
        delete_privileged_network(&node, reports).await;
    }
);

// Keep one overlay serving so that withdrawing the other cannot drop their shared program.
local_test!(nodeport_withdraws_only_the_unused_reply_filter, {
    let Some((_config, route)) =
        isolated_publisher("reply_hooks::nodeport_withdraws_only_the_unused_reply_filter").await
    else {
        return;
    };
    let node = create_privileged_node().await;
    let create_overlay = |name, subnet| {
        create_nodeport_network(
            &node,
            privileged_test_network(name, "", subnet, 1450, Vec::new()),
            NetworkStatus::Ready,
        )
    };
    let payments = create_overlay("payments", "10.218.86.0/24").await.id;
    let reports = create_overlay("reports", "10.218.87.0/24").await.id;
    let payments_service = publish(&node, payments, "payments", NODEPORT_HTTP_PORT).await;
    let reports_service = publish(&node, reports, "reports", NODEPORT_HTTP_REMAP_PORT).await;
    assert_eq!(reply_filter_count(&route, payments).await, Some(1));
    assert_eq!(reply_filter_count(&route, reports).await, Some(1));

    remove_service_via_rpc(&node.clients.cluster.services, payments_service).await;
    assert!(
        wait_until(
            Duration::from_secs(60),
            Duration::from_millis(100),
            || async { reply_filter_count(&route, payments).await == Some(0) }
        )
        .await,
        "withdrawing the last socket should detach the payments reply filter"
    );
    let reports_address = format!("127.0.0.1:{NODEPORT_HTTP_REMAP_PORT}");
    assert!(
        serves(&reports_address, "reports").await,
        "reports should continue serving on the other overlay"
    );

    let new_payments = publish(&node, payments, "payments-republished", NODEPORT_HTTP_PORT).await;
    assert_eq!(
        reply_filter_count(&route, payments).await,
        Some(1),
        "republication should install exactly one reply filter"
    );
    assert_eq!(
        reply_filter_count(&route, reports).await,
        Some(1),
        "the reports overlay should still have one reply filter"
    );

    remove_service_via_rpc(&node.clients.cluster.services, new_payments).await;
    remove_service_via_rpc(&node.clients.cluster.services, reports_service).await;
    delete_privileged_network(&node, payments).await;
    delete_privileged_network(&node, reports).await;
});
