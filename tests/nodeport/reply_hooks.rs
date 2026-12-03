use super::*;
use crate::common::privileged_networking::create_nodeport_network_with_block;
use mantissa::network::snat::bridge_interface;
use mantissa::network::types::NetworkStatus;
use nlink::{Connection, Route, TcHandle};

/// Read the installed egress filters directly from the private interface. The controller's
/// status cannot tell us whether the kernel still has a filter it was asked to detach.
async fn reply_filter_count(route: &Connection<Route>, network: Uuid) -> usize {
    let iface = bridge_interface(network);
    route
        .get_filters_by_parent(iface.as_str(), TcHandle::CLSACT_EGRESS)
        .await
        .expect("list filters on the private interface")
        .iter()
        .filter(|filter| filter.bpf_info().is_some())
        .count()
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

/// Replace the private interface and read its source address once the service answers again.
async fn source_after_link_replacement(
    node: &HeadlessNode,
    route: &Connection<Route>,
    network: Uuid,
    service: &str,
    port: u16,
) -> IpAddr {
    let iface = bridge_interface(network);
    route
        .del_link(iface.as_str())
        .await
        .expect("remove the old private link");
    node.controllers
        .networks
        .schedule_spec_change(network)
        .await;

    // Wait for the new link and reply hook before sending traffic. A request sent
    // through the old publication could turn the idle address into a used one.
    let address = format!("127.0.0.1:{port}");
    assert!(
        wait_until(
            Duration::from_secs(60),
            Duration::from_millis(100),
            || async {
                route
                    .get_link_by_name(iface.as_str())
                    .await
                    .expect("look up the new private link")
                    .is_some()
                    && reply_filter_count(route, network).await == 1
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

// Payments has one idle address. Reports has served traffic and needs a spare address
// while the first one is reserved for delayed replies.
local_test!(
    nodeport_reuses_only_idle_source_addresses_after_link_replacement,
    {
        let Some(_config) = enable_forwarding() else {
            return;
        };
        let node = create_privileged_node().await;
        let route = Connection::<Route>::new().expect("open a netlink connection");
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

        // Read readiness without opening a connection that would use the payments address.
        assert!(
            wait_until(
                Duration::from_secs(60),
                Duration::from_millis(100),
                || async {
                    node.controllers
                        .networks
                        .public_endpoint_snapshots()
                        .await
                        .iter()
                        .any(|endpoint| {
                            endpoint.key.service_id == payments_service && endpoint.ready
                        })
                }
            )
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
        remove_service_via_rpc(&node.clients.cluster.services, payments_service).await;
        remove_service_via_rpc(&node.clients.cluster.services, reports_service).await;
        delete_privileged_network(&node, payments).await;
        delete_privileged_network(&node, reports).await;
    }
);

// Keep one overlay serving so that withdrawing the other cannot drop their shared program.
local_test!(nodeport_withdraws_only_the_unused_reply_filter, {
    let Some(_config) = enable_forwarding() else {
        return;
    };
    let node = create_privileged_node().await;
    let route = Connection::<Route>::new().expect("open a netlink connection");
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
    assert_eq!(reply_filter_count(&route, payments).await, 1);
    assert_eq!(reply_filter_count(&route, reports).await, 1);

    remove_service_via_rpc(&node.clients.cluster.services, payments_service).await;
    assert!(
        wait_until(
            Duration::from_secs(60),
            Duration::from_millis(100),
            || async { reply_filter_count(&route, payments).await == 0 }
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
        1,
        "republication should install exactly one reply filter"
    );
    assert_eq!(
        reply_filter_count(&route, reports).await,
        1,
        "the reports overlay should still have one reply filter"
    );

    remove_service_via_rpc(&node.clients.cluster.services, new_payments).await;
    remove_service_via_rpc(&node.clients.cluster.services, reports_service).await;
    delete_privileged_network(&node, payments).await;
    delete_privileged_network(&node, reports).await;
});
