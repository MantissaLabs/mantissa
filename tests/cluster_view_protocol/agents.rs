//! Drive split and merge through topology with durable agent rows. The VM
//! tests exercise the disk itself, including shutdown and verification.

use crate::common;
use common::cluster_views::{merge_cluster_views, split_two_nodes_with_policy};
use common::convergence::wait_until;
use common::testkit::TestNode;
use mantissa::agents::types::{
    AgentRecordValue, AgentRunSpecValue, AgentRunStatus, AgentSessionSpecValue,
};
use mantissa::workload::model::{
    ExecutionPlatform, IsolationMode, WorkloadAgentRunMetadata, WorkloadOwner, WorkloadPhase,
    WorkloadValue,
};
use mantissa_protocol::sync::Domain;
use mantissa_protocol::topology::{SplitNetworkPolicy, SplitServicePolicy};
use mantissa_store::gc::{GcBarrier, StoreGcPolicy};
use mantissa_store::mvreg::{MvReg, MvRegEntry, VectorClock};
use mantissa_store::uuid_key::UuidKey;
use serde_json::json;
use std::time::Duration;
use uuid::Uuid;

// A split that preserves every other runtime row must still isolate private disks.
local_test!(preserve_split_keeps_agent_history_with_the_disk, {
    check_split(SplitServicePolicy::Preserve)
        .await
        .expect("split and merge with Preserve");
});

// Partitioning ordinary workloads must leave the same agent history on the owner.
local_test!(partitioned_split_keeps_agent_history_with_the_disk, {
    check_split(SplitServicePolicy::Partitioned)
        .await
        .expect("split and merge with Partitioned");
});

/// Seed each phase directly so sync must repair missed gossip. After the
/// split, advance one save and collect another session's deletion before merge.
async fn check_split(policy: SplitServicePolicy) -> anyhow::Result<()> {
    let mut nodes = TestNode::new_cluster_tcp_with_tick(2, 100).await?;
    let [owner, peer] = nodes.as_mut_slice() else {
        anyhow::bail!("expected an owner and one peer");
    };
    let local = &owner.node.registries.agents;
    let remote = &peer.node.registries.agents;

    let (running, active) = turn(owner.id(), AgentRunStatus::Running)?;
    let (mut saving, mut candidate) = turn(owner.id(), AgentRunStatus::Saving)?;
    let (idle, saved) = turn(owner.id(), AgentRunStatus::Succeeded)?;
    let (_, orphan) = turn(owner.id(), AgentRunStatus::Succeeded)?;
    let (other, other_run) = turn(peer.id(), AgentRunStatus::Succeeded)?;

    for run in [&active, &candidate, &saved, &orphan] {
        write_run(owner, run).await?;
    }

    // A run and a workload can be visible without their session.
    let workload = exited_workload(&orphan, owner.id())?;
    let mut ordinary = workload.clone();
    ordinary.id = Uuid::new_v4();
    ordinary.owner = None;
    for value in [workload, ordinary.clone()] {
        owner
            .node
            .stores
            .workloads
            .upsert(&UuidKey::from(value.id), value.into())
            .await?;
    }
    wait_for_roots(owner, peer).await;
    assert_eq!(remote.get_run(orphan.id)?, Some(orphan.clone()));

    write_session(owner, &running).await?;
    write_session(owner, &saving).await?;
    compact_concurrent_saves(owner, &idle).await?;

    let (mut unbound, _) = turn(owner.id(), AgentRunStatus::Succeeded)?;
    unbound.bound_node_id = None;
    unbound.saved_run_id = None;
    write_session(owner, &unbound).await?;
    write_session(peer, &other).await?;
    write_run(peer, &other_run).await?;
    wait_for_roots(owner, peer).await;

    let (_, left, right) =
        split_two_nodes_with_policy(owner, peer, policy, SplitNetworkPolicy::Preserve).await;
    for session in [&running, &saving, &idle] {
        assert_eq!(local.get_session(session.id)?.as_ref(), Some(session));
        assert!(remote.get_session(session.id)?.is_none());
        assert!(
            !peer
                .node
                .stores
                .agents
                .has_tombstone(&UuidKey::from(session.id))?
        );
    }
    for run in [&active, &candidate, &saved, &orphan] {
        assert_eq!(local.get_run(run.id)?.as_ref(), Some(run));
        assert!(remote.get_run(run.id)?.is_none());
    }
    assert_eq!(remote.get_session(unbound.id)?, Some(unbound));
    assert!(local.get_session(other.id)?.is_none());
    assert_eq!(remote.get_session(other.id)?, Some(other.clone()));

    let workloads = &peer.node.stores.workloads;
    let orphan_key = UuidKey::from(orphan.id);
    assert!(workloads.get_snapshot(&orphan_key)?.is_none());
    assert!(!workloads.has_tombstone(&orphan_key)?);
    assert_eq!(
        workloads
            .get_snapshot(&UuidKey::from(ordinary.id))?
            .is_some(),
        policy == SplitServicePolicy::Preserve,
        "an ordinary workload must follow the service policy"
    );

    candidate.mark_succeeded(Some(0), None);
    saving.mark_waiting_input(candidate.id, None);
    saving.saved_run_id = Some(candidate.id);
    write_run(owner, &candidate).await?;
    write_session(owner, &saving).await?;
    delete_and_collect(owner, idle.id, saved.id).await?;

    merge_cluster_views(owner, left, right).await;
    wait_for_roots(owner, peer).await;

    for registry in [local, remote] {
        let restored = registry.get_session(saving.id)?.expect("merged session");
        assert_eq!(restored.saved_run_id, Some(candidate.id));
        assert_eq!(restored.bound_node_id, Some(owner.id()));
        assert_eq!(
            registry.list_runs(Some(saving.id))?,
            vec![candidate.clone()]
        );
        assert_eq!(registry.get_session(other.id)?.as_ref(), Some(&other));
        assert!(registry.get_session(idle.id)?.is_none());
        assert!(registry.get_run(saved.id)?.is_none());
    }
    assert!(workloads.get_snapshot(&orphan_key)?.is_some());

    // A surviving replica can still answer reads, but a missing worker
    // must not let it accept input against a disk it cannot access.
    owner.node.stop_cluster_background_tasks();
    owner.stop().await?;
    let refused = Uuid::new_v4();
    let error = peer
        .node
        .controllers
        .agents
        .submit_input(saving.id, refused, saving.phase_version, "next turn".into())
        .await
        .expect_err("peer took over an offline worker's session");
    assert!(
        error.to_string().contains(&owner.id().to_string()),
        "{error}"
    );
    assert!(remote.get_run(refused)?.is_none());
    assert_eq!(remote.get_session(saving.id)?, Some(saving));

    Ok(())
}

/// Represent a turn whose workload has already been accepted. The owner
/// waits for the workload row instead of launching again while it is missing.
fn turn(
    node: Uuid,
    phase: AgentRunStatus,
) -> anyhow::Result<(AgentSessionSpecValue, AgentRunSpecValue)> {
    let execution = serde_json::from_value(json!({
        "image": "example.org/review:v1",
        "cpu_millis": 500,
        "memory_bytes": 64 * 1024 * 1024
    }))?;
    let mut session = AgentSessionSpecValue::new(
        Uuid::new_v4(),
        "review",
        execution,
        ExecutionPlatform::MicroVm,
        IsolationMode::Sandboxed,
        None,
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
        None,
    );
    session.bound_node_id = Some(node);

    let mut run = AgentRunSpecValue::new(
        Uuid::new_v4(),
        session.id,
        session.name.clone(),
        session.execution.clone(),
        session.execution_platform,
        session.isolation_mode,
        None,
        Some("review".into()),
    );
    run.bound_node_id = Some(node);
    run.mark_running(run.id, None);
    session.mark_run_running(run.id, None);
    run.status = phase;
    if phase == AgentRunStatus::Succeeded {
        session.mark_waiting_input(run.id, None);
        session.saved_run_id = Some(run.id);
    }

    Ok((session, run))
}

/// Persist a terminal workload independently of the Agents store to model
/// the order in which the two domains can arrive on the other node.
fn exited_workload(run: &AgentRunSpecValue, node: Uuid) -> anyhow::Result<WorkloadValue> {
    let mut owner = WorkloadAgentRunMetadata::new(run.session_id, &run.session_name, run.id);
    owner.bound_node_id = run.bound_node_id;
    let value = serde_json::from_value(json!({
        "id": run.id,
        "name": "review",
        "image": run.execution.image,
        "execution_platform": run.execution_platform,
        "isolation_mode": run.isolation_mode,
        "state": WorkloadPhase::Exited(0),
        "created_at": run.created_at,
        "updated_at": run.updated_at,
        "command": [],
        "node_id": node,
        "node_name": "worker",
        "cpu_millis": run.execution.cpu_millis,
        "memory_bytes": run.execution.memory_bytes,
        "owner": WorkloadOwner::AgentRun(owner),
        "task_epoch": 1,
        "launch_attempt": 1
    }))?;

    Ok(value)
}

/// A late copy of the previous turn must lose to the same saved run before
/// compaction, after compaction and after another delivery of the old value.
async fn compact_concurrent_saves(
    node: &TestNode,
    saved: &AgentSessionSpecValue,
) -> anyhow::Result<()> {
    let store = &node.node.stores.agents;
    let registry = &node.node.registries.agents;
    let key = UuidKey::from(saved.id);

    let entry = |actor, session| {
        let mut clock = VectorClock::new();
        clock.increment(actor);
        MvRegEntry::new(clock, AgentRecordValue::Session(Box::new(session)))
    };
    let mut previous = saved.clone();
    previous.event_sequence -= 1;
    previous.saved_run_id = Some(Uuid::new_v4());
    let stale = entry(Uuid::new_v4(), previous);
    let concurrent = MvReg::from_entries(vec![entry(node.id(), saved.clone()), stale.clone()]);

    store
        .apply_delta_chunk_update_mst(vec![(key, concurrent)], Vec::new())
        .await?;
    assert_eq!(registry.get_session(saved.id)?.as_ref(), Some(saved));

    let policy = StoreGcPolicy {
        mvreg_batch_limit: 64,
        mvreg_max_values: Some(1),
        ..Default::default()
    };
    let report = store.compact_registers(&policy).await?;
    assert_eq!(report.registers_compacted, 1);
    assert_eq!(registry.get_session(saved.id)?.as_ref(), Some(saved));

    let replay = MvReg::from_entries(vec![stale]);
    store
        .apply_delta_chunk_update_mst(vec![(key, replay)], Vec::new())
        .await?;
    let retained = store.get_reg(&key)?.expect("compacted session");
    assert_eq!(retained.entries().len(), 1);
    assert_eq!(registry.get_session(saved.id)?.as_ref(), Some(saved));

    Ok(())
}

/// Simulate a session update for which the gossip notification was lost.
async fn write_session(node: &TestNode, session: &AgentSessionSpecValue) -> anyhow::Result<()> {
    let row = AgentRecordValue::Session(Box::new(session.clone()));
    node.node
        .stores
        .agents
        .upsert(&UuidKey::from(session.id), row)
        .await?;
    Ok(())
}

/// Write just the run so it can arrive at a peer before its session.
async fn write_run(node: &TestNode, run: &AgentRunSpecValue) -> anyhow::Result<()> {
    let row = AgentRecordValue::Run(Box::new(run.clone()));
    node.node
        .stores
        .agents
        .upsert(&UuidKey::from(run.id), row)
        .await?;
    Ok(())
}

/// The owner is alone in its child. It can prune both tombstones without
/// any acknowledgement from the node that used to hold a replica.
async fn delete_and_collect(node: &TestNode, session: Uuid, run: Uuid) -> anyhow::Result<()> {
    let store = &node.node.stores.agents;
    store.remove(&UuidKey::from(session)).await?;
    store.remove(&UuidKey::from(run)).await?;

    let policy = StoreGcPolicy {
        tombstone_batch_limit: 2,
        ..Default::default()
    };
    let barrier = GcBarrier {
        active_peer_count: 1,
        root_schema_version: node
            .node
            .controllers
            .topology
            .supported_root_schema_version(),
        safe_observed_before_unix_ms: u64::MAX,
    };
    let report = store
        .garbage_collect_tombstones(&policy, barrier, u64::MAX)
        .await?;
    assert_eq!(report.tombstones_pruned, 2);

    Ok(())
}

/// Require each domain by name so an omitted root cannot count as convergence.
async fn roots(node: &TestNode) -> [(Domain, Vec<u8>); 3] {
    let view = node.node.controllers.topology.active_cluster_view();
    let mut request = node.node.clients.cluster.sync.get_roots_for_view_request();
    view.write_capnp(request.get().init_req().init_view());
    let response = request.send().promise.await.expect("local sync roots");
    let entries = response
        .get()
        .expect("sync response")
        .get_roots()
        .expect("domain roots");

    [Domain::Agents, Domain::Workloads, Domain::RegistryCatalog].map(|domain| {
        let entry = entries
            .iter()
            .find(|entry| entry.get_domain() == Ok(domain))
            .unwrap_or_else(|| panic!("missing {domain:?} root"));
        let digest = entry.get_root_digest().expect("domain root digest");
        assert!(!digest.is_empty(), "empty {domain:?} root");

        (domain, digest.to_vec())
    })
}

/// Membership can converge before any of the agent's data arrives.
async fn wait_for_roots(left: &TestNode, right: &TestNode) {
    let converged = wait_until(
        Duration::from_secs(15),
        Duration::from_millis(50),
        || async { roots(left).await == roots(right).await },
    )
    .await;

    if !converged {
        assert_eq!(
            roots(left).await,
            roots(right).await,
            "split data did not converge"
        );
    }
}
