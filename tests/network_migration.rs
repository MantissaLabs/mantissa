#[macro_use]
mod common;

use std::time::Duration;

use common::convergence::wait_until;
use common::testkit::TestNode;
use mantissa::network::snat::migration::writer_digest;
use mantissa::network::types::{
    NetworkAttachmentDraft, NetworkAttachmentState, NetworkAttachmentValue,
    compute_network_attachment_id,
};
use mantissa_client::networks::{SnatReservationChange, SnatReservationWitness};
use mantissa_protocol::network::{NetworkDriver, NetworkRealizationSelection};
use uuid::Uuid;

/// Create a VXLAN overlay with the explicit empty reservation used before migration.
async fn create_overlay(node: &TestNode) -> Uuid {
    let mut request = node.node.clients.cluster.networks.create_request();
    let mut spec = request.get().init_spec();
    spec.set_name("reservation-migration");
    spec.set_driver(NetworkDriver::Vxlan);
    spec.set_subnet_cidr("10.245.244.0/24");
    spec.set_realization(NetworkRealizationSelection::OnDemand);
    spec.init_snat_source_cidrs(0);

    let reply = request.send().promise.await.expect("create overlay");
    let response = reply.get().expect("decode create response");
    Uuid::from_slice(response.get_network_id().expect("read response network ID"))
        .expect("network UUID")
}

/// Ask one writer for a witness using the same RPC as deployment provisioning.
async fn check(
    node: &TestNode,
    change: &SnatReservationChange,
    install: bool,
) -> anyhow::Result<SnatReservationWitness> {
    let mut request = node
        .node
        .clients
        .cluster
        .networks
        .check_snat_reservation_request();
    let mut params = request.get();
    params.set_install(install);
    change.write(params.init_change());

    let reply = request.send().promise.await?;
    SnatReservationWitness::from_reader(reply.get()?.get_witness()?)
}

/// Publish a proposal through the same proof checks that protect the inventory.
async fn commit(
    node: &TestNode,
    change: &SnatReservationChange,
    witnesses: &[SnatReservationWitness],
) -> Result<(), capnp::Error> {
    let mut request = node
        .node
        .clients
        .cluster
        .networks
        .commit_snat_reservation_request();
    let mut params = request.get();
    change.write(params.reborrow().init_change());
    let mut proofs = params.init_witnesses(witnesses.len() as u32);
    for (index, witness) in witnesses.iter().enumerate() {
        witness.write(proofs.reborrow().get(index as u32));
    }

    request.send().promise.await?;
    Ok(())
}

local_test!(reservation_waits_for_every_writer_and_in_flight_task, {
    // Each writer must check its pinned VIPs before it can approve a reservation.
    #[cfg(target_os = "linux")]
    if !common::privileged_networking::privileged_networking_enabled("SNAT reservation migration") {
        return;
    }

    let cluster = TestNode::new_cluster_inproc(2)
        .await
        .expect("start two writers");
    TestNode::assert_cluster_size_all(&cluster, 2, "both address writers must be known").await;
    let coordinator = &cluster[0];
    let other = &cluster[1];
    let network_id = create_overlay(coordinator).await;
    let registry = &other.node.registries.networks;

    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                registry
                    .get_spec(network_id)
                    .expect("look up network")
                    .is_some()
            }
        )
        .await,
        "the second writer must see the network before its local check"
    );

    let change = SnatReservationChange {
        network_id,
        subnet_cidr: "10.245.244.0/24".into(),
        previous_cidrs: Vec::new(),
        cidrs: vec!["10.245.244.224/28".into()],
        writer_digest: writer_digest(vec![coordinator.id(), other.id()]),
    };
    let local = check(coordinator, &change, true)
        .await
        .expect("install local exclusion");
    let missing = commit(coordinator, &change, std::slice::from_ref(&local))
        .await
        .expect_err("one writer cannot commit the reservation");
    assert!(missing.to_string().contains("missing reservation witness"));

    let task_id = Uuid::new_v4();
    let attachment_id = compute_network_attachment_id(task_id, network_id);
    registry
        .upsert_attachment(NetworkAttachmentValue::new(NetworkAttachmentDraft {
            id: attachment_id,
            task_id,
            node_id: other.id(),
            instance_id: "task-starting".into(),
            network_id,
            task_updated_at: None,
            requested_ip: None,
            assigned_ip: Some("10.245.244.226".into()),
            mac: None,
            state: NetworkAttachmentState::Configuring,
            error: None,
            traffic_published: false,
            service_name: None,
            template_name: None,
        }))
        .await
        .expect("reserve an address before a task finishes starting");

    let occupied = check(other, &change, false)
        .await
        .expect_err("in-flight address must block migration");
    assert!(occupied.to_string().contains("10.245.244.226"));
    let current = coordinator
        .node
        .registries
        .networks
        .get_spec(network_id)
        .expect("look up network")
        .expect("coordinator still has the network");
    assert!(
        current.snat_source_cidrs.is_empty(),
        "the inventory must still see an empty reservation"
    );

    registry
        .remove_attachment(attachment_id)
        .await
        .expect("release the task address");
    let remote = check(other, &change, true)
        .await
        .expect("install the remaining exclusion");
    commit(coordinator, &change, &[local, remote])
        .await
        .expect("commit with both witnesses");

    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                registry
                    .get_spec(network_id)
                    .expect("look up network on the second writer")
                    .is_some_and(|spec| spec.snat_source_cidrs == change.cidrs)
            }
        )
        .await,
        "the committed reservation must replicate to the other writer"
    );
});
