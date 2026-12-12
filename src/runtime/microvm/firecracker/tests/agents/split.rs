//! Exercise the same published disk on both sides of a planned split.

use super::*;
use mantissa_client::clusters::{
    self, ClusterOperationStage, MergeServicePolicy, SplitNetworkPolicy, SplitServicePolicy,
};

/// Preserving ordinary workloads must still keep the private save with its worker.
#[tokio::test]
async fn firecracker_agent_snapshot_survives_preserve_split_and_merge() -> Result<()> {
    check_split(SplitServicePolicy::Preserve).await
}

/// Pruning workloads must leave the published snapshot usable in both children.
#[tokio::test]
async fn firecracker_agent_snapshot_survives_partitioned_split_and_merge() -> Result<()> {
    check_split(SplitServicePolicy::Partitioned).await
}

/// Give each child a worker and a second registry holder, so both can
/// keep two copies after splitting the original four-node cluster.
async fn check_split(policy: SplitServicePolicy) -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    with_worker(async |left, publisher, image| {
        with_worker(async |right, worker, _| {
            let directory = tempfile::tempdir()?;
            let first = ContentStore::open(directory.path().join("first"), Default::default())?;
            let second = ContentStore::open(directory.path().join("second"), Default::default())?;
            let first = HeadlessNode::new_tcp_with_registry(first).await?;
            let second = HeadlessNode::new_tcp_with_registry(second).await?;

            let result = exercise_split(
                [left, &first, right, &second],
                publisher,
                worker,
                image,
                policy,
            )
            .await;
            first.shutdown().await?;
            second.shutdown().await?;

            result
        })
        .await
    })
    .await
}

/// Each worker needs its own runtime, image cache, cluster identity and admin socket.
async fn with_worker(
    exercise: impl AsyncFnOnce(&HeadlessNode, &ClientConfig, &str) -> Result<()>,
) -> Result<()> {
    let mut fixture = Fixture::new().await?;
    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("Firecracker runtime")?;
            let root = fixture._directory.path();
            let db = Arc::new(Database::create(root.join("worker.redb"))?);
            let store = ContentStore::open(root.join("registry"), Default::default())?;
            let image = fixture._registry.image();

            with_agent_node(fixture, backend, db, &store, async |node, client| {
                exercise(node, client, &image).await
            })
            .await
        })
        .await
}

/// Split while the parent is saving its next turn. Merge only after each
/// child has read the original disk and saved a private edit.
async fn exercise_split(
    nodes: [&HeadlessNode; 4],
    publisher: &ClientConfig,
    worker: &ClientConfig,
    image: &str,
    policy: SplitServicePolicy,
) -> Result<()> {
    let [left, first, right, second] = nodes;
    let token = left.current_join_token().await?;
    for peer in [first, right, second] {
        peer.join_anchor_addr(&left.client_addr(), &token).await?;
    }
    wait_for_members(&nodes).await?;

    let setup = agent_manifest(image, "session", "write patch")?;
    let parent = agents::run_manifest(publisher, &setup, Default::default()).await?;
    let session = Uuid::parse_str(&parent.session_id)?;
    agents::wait(
        publisher,
        &parent.session_id,
        parent.run_id,
        Some(TURN_TIMEOUT),
    )
    .await?;
    let snapshot = agents::publish_snapshot(publisher, session, parent.run_id, None).await?;
    assert_eq!(snapshot.copies, 2);

    let next = agents::submit_input(publisher, session, "add test", None, None).await?;
    check_slot_reuse(left, session, next).await?;
    let split = clusters::split_by_explicit_nodes(
        publisher,
        None,
        "blue",
        "green",
        &[left.id, first.id],
        &[right.id, second.id],
        false,
        policy,
        SplitNetworkPolicy::Preserve,
    )
    .await?;
    wait_for_commit(publisher, split.id).await?;
    wait_for_members(&[left, first]).await?;
    wait_for_members(&[right, second]).await?;

    assert!(right.registries.agents.get_session(session)?.is_none());
    assert!(right.registries.agents.get_run(next)?.is_none());

    let saved = agents::wait(
        publisher,
        &parent.session_id,
        Some(next),
        Some(TURN_TIMEOUT),
    )
    .await?;
    assert_eq!(saved.snapshot.saved_run_id, Some(next));
    assert!(right.registries.agents.get_session(session)?.is_none());

    let child = agent_manifest(&snapshot.reference, "session", "child edit")?;
    let start = async |client: &ClientConfig| {
        let accepted = agents::run_manifest(client, &child, Default::default()).await?;
        let detail = agents::wait(
            client,
            &accepted.session_id,
            accepted.run_id,
            Some(TURN_TIMEOUT),
        )
        .await?;
        assert_eq!(detail.snapshot.saved_run_id, accepted.run_id);

        Ok::<_, anyhow::Error>(accepted.session_id)
    };
    let (blue, green) = tokio::try_join!(start(publisher), start(worker))?;
    assert_ne!(blue, green);

    let merge = clusters::merge_by_cluster_id(
        publisher,
        &split.target_views[0].cluster_id.to_string(),
        &split.target_views[1].cluster_id.to_string(),
        false,
        MergeServicePolicy::Preserve,
        &[],
    )
    .await?;
    wait_for_commit(publisher, merge.id).await?;
    wait_for_members(&nodes).await?;

    let check = agents::submit_input(publisher, session, "check files", None, None).await?;
    agents::wait(
        publisher,
        &parent.session_id,
        Some(check),
        Some(TURN_TIMEOUT),
    )
    .await?;
    assert_eq!(left.registries.agents.list_runs(Some(session))?.len(), 3);

    restore::close_and_delete(publisher, &blue).await?;
    restore::close_and_delete(worker, &green).await?;
    restore::close_and_delete(publisher, &parent.session_id).await
}

/// Topology validates the saved view count and registry readiness on
/// every member. A locally finished join can precede both observations.
async fn wait_for_members(nodes: &[&HeadlessNode]) -> Result<()> {
    tokio::time::timeout(TURN_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(100));
        loop {
            poll.tick().await;
            let view = nodes[0].controllers.topology.active_cluster_view();
            let ready = nodes.iter().all(|node| {
                node.controllers.topology.active_cluster_view() == view
                    && node
                        .stores
                        .cluster_view
                        .winning_cluster_node_count_for(view.cluster_id)
                        .is_ok_and(|count| {
                            count.is_some_and(|count| {
                                count.source_view == view
                                    && count.node_count as usize == nodes.len()
                            })
                        })
                    && nodes.iter().all(|peer| {
                        node.registries
                            .peers
                            .peer_readiness(peer.id)
                            .is_some_and(|status| status.is_ready())
                    })
            });
            if ready {
                break;
            }
        }
    })
    .await
    .context("cluster membership did not converge")
}

/// Fail with the operation details when preflight rejects the proposed view.
async fn wait_for_commit(client: &ClientConfig, id: Uuid) -> Result<()> {
    let result = tokio::time::timeout(
        TURN_TIMEOUT,
        clusters::wait_for_cluster_operation(client, id),
    )
    .await??;
    ensure!(
        result.stage == ClusterOperationStage::Finalized,
        "cluster operation {id}: {}",
        result.details
    );

    Ok(())
}
