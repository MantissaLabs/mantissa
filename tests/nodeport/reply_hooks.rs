use super::*;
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
