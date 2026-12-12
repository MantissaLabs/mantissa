//! Exercise topology operations through the same RPCs used by cluster administrators.

use crate::common::convergence::{
    current_cluster_view, wait_for_cluster_view, wait_for_operation_stage,
};
use crate::common::testkit::TestNode;
use mantissa::cluster::ClusterViewId;
use mantissa::node::id::set_node_id;
use mantissa_protocol::topology::{ClusterOperationStage, SplitNetworkPolicy, SplitServicePolicy};
use std::time::Duration;
use uuid::Uuid;

/// Splits a two-node cluster into one node per target view through the public topology RPC.
pub async fn split_two_node_cluster(
    anchor: &TestNode,
    joiner: &TestNode,
) -> (Uuid, ClusterViewId, ClusterViewId) {
    split_two_nodes_with_policy(
        anchor,
        joiner,
        SplitServicePolicy::Partitioned,
        SplitNetworkPolicy::Isolate,
    )
    .await
}

/// Choose both policies explicitly so a test can exercise a split that
/// would otherwise preserve every service and network row.
pub async fn split_two_nodes_with_policy(
    anchor: &TestNode,
    joiner: &TestNode,
    services: SplitServicePolicy,
    networks: SplitNetworkPolicy,
) -> (Uuid, ClusterViewId, ClusterViewId) {
    let source_view = current_cluster_view(&anchor.topology()).await;
    let mut split_req = anchor.topology().split_cluster_request();
    {
        let mut req = split_req.get().init_req();
        req.set_operation_id(Uuid::new_v4().as_bytes());
        req.reborrow().init_dependency_operation_ids(0);
        source_view.write_capnp(req.reborrow().init_source_view());

        req.set_service_policy(services);
        req.set_network_policy(networks);

        let mut targets = req.reborrow().init_targets(2);
        let mut left = targets.reborrow().get(0);
        left.set_name("left");
        let mut left_selector = left.reborrow().init_selector();
        left_selector.reborrow().init_clauses(0);
        let mut left_nodes = left_selector.reborrow().init_explicit_nodes(1);
        set_node_id(left_nodes.reborrow().get(0), &anchor.id());

        let mut right = targets.reborrow().get(1);
        right.set_name("right");
        let mut right_selector = right.reborrow().init_selector();
        right_selector.reborrow().init_clauses(0);
        let mut right_nodes = right_selector.reborrow().init_explicit_nodes(1);
        set_node_id(right_nodes.reborrow().get(0), &joiner.id());

        req.set_dry_run(false);
    }

    let split_resp = split_req.send().promise.await.expect("splitCluster send");
    let split_op = split_resp
        .get()
        .expect("splitCluster get")
        .get_op()
        .expect("split operation");
    let split_targets = split_op.get_target_views().expect("split target views");
    let left_view = ClusterViewId::from_capnp(split_targets.get(0)).expect("left split view");
    let right_view = ClusterViewId::from_capnp(split_targets.get(1)).expect("right split view");
    let split_id = split_op.get_id().expect("split operation id").to_vec();
    let split_id = Uuid::from_slice(&split_id).expect("split operation UUID");

    wait_for_operation_stage(
        &anchor.topology(),
        split_id.as_bytes(),
        ClusterOperationStage::Finalized,
        Duration::from_secs(15),
    )
    .await;
    wait_for_cluster_view(&anchor.topology(), left_view, Duration::from_secs(15)).await;
    wait_for_cluster_view(&joiner.topology(), right_view, Duration::from_secs(15)).await;

    (split_id, left_view, right_view)
}

/// Merges two cluster views through the public topology RPC and returns the operation id.
pub async fn merge_cluster_views(
    requester: &TestNode,
    source_view: ClusterViewId,
    destination_view: ClusterViewId,
) -> Uuid {
    let mut merge_req = requester.topology().merge_clusters_request();
    {
        let mut req = merge_req.get().init_req();
        req.set_operation_id(Uuid::new_v4().as_bytes());
        req.reborrow().init_dependency_operation_ids(0);
        source_view.write_capnp(req.reborrow().init_source_view());
        destination_view.write_capnp(req.reborrow().init_destination_view());
        req.set_dry_run(false);
    }

    let merge_resp = merge_req.send().promise.await.expect("mergeClusters send");
    let merge_op = merge_resp
        .get()
        .expect("mergeClusters get")
        .get_op()
        .expect("merge operation");
    let merge_id = merge_op.get_id().expect("merge operation id").to_vec();
    let merge_id = Uuid::from_slice(&merge_id).expect("merge operation UUID");

    wait_for_operation_stage(
        &requester.topology(),
        merge_id.as_bytes(),
        ClusterOperationStage::Finalized,
        Duration::from_secs(15),
    )
    .await;
    wait_for_cluster_view(
        &requester.topology(),
        destination_view,
        Duration::from_secs(15),
    )
    .await;

    merge_id
}
