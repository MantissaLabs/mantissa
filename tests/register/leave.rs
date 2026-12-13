use std::cell::Cell;
use std::rc::Rc;

use mantissa::node::id::read_node_id;
use mantissa::store::replicated::peers::PeersStore;
use mantissa::topology::Topology;
use mantissa_protocol::gossip::{gossip, gossip_message};
use mantissa_protocol::server::{self, cluster_session};
use mantissa_protocol::topology::topology_event;
use mantissa_store::uuid_key::UuidKey;

use super::churn_cluster_config;
use crate::common::{self, testkit::TestNode};

enum LeaveFault {
    DropNotification {
        count: usize,
    },
    LoseReply {
        survivor: Box<Topology>,
        survivor_peers: PeersStore,
        leaving_peers: PeersStore,
    },
}

/// Simulates failures in leave notifications while normal peer traffic still works.
struct LeaveNotificationFault {
    session: cluster_session::Client,
    gossip: gossip::Client,
    fault: LeaveFault,
    attempts: Cell<usize>,
}

impl LeaveNotificationFault {
    /// Installs the fault on the route used by the departing node, including session refreshes.
    async fn install(leaving: &TestNode, survivor: &TestNode, fault: LeaveFault) -> Rc<Self> {
        let registry = &leaving.node.registries.peers;
        let gossip = registry
            .gossip_client_for_unscoped(survivor.id())
            .await
            .expect("resolve survivor gossip")
            .expect("survivor gossip is available");
        let session = registry
            .cached_session_for(survivor.id())
            .await
            .expect("survivor session was cached");

        let fault = Rc::new(Self {
            session,
            gossip,
            fault,
            attempts: Cell::new(0),
        });
        registry
            .attach_handle_and_session(
                survivor.id(),
                capnp_rpc::new_client_from_rc(fault.clone()),
                capnp_rpc::new_client_from_rc(fault.clone()),
            )
            .await;

        fault
    }
}

impl server::Server for LeaveNotificationFault {
    /// Keeps the fault installed when the departing node reconnects using its join ticket.
    async fn get_session(
        self: Rc<Self>,
        _params: server::GetSessionParams,
        mut results: server::GetSessionResults,
    ) -> Result<(), capnp::Error> {
        results
            .get()
            .init_result()
            .set_accepted(capnp_rpc::new_client_from_rc(self));
        Ok(())
    }
}

impl cluster_session::Server for LeaveNotificationFault {
    /// Keeps periodic sync working while the leave notification is retried.
    async fn get_sync(
        self: Rc<Self>,
        _params: cluster_session::GetSyncParams,
        mut results: cluster_session::GetSyncResults,
    ) -> Result<(), capnp::Error> {
        let response = self.session.get_sync_request().send().promise.await?;
        results.get().set_sync(response.get()?.get_sync()?);
        Ok(())
    }

    /// Preserves the peer's view for the sync and gossip session checks.
    async fn get_cluster_view(
        self: Rc<Self>,
        _params: cluster_session::GetClusterViewParams,
        mut results: cluster_session::GetClusterViewResults,
    ) -> Result<(), capnp::Error> {
        let response = self
            .session
            .get_cluster_view_request()
            .send()
            .promise
            .await?;
        results.get().set_view(response.get()?.get_view()?)?;
        Ok(())
    }

    /// Keeps health checks on the real peer while the leave notification is retried.
    async fn get_capabilities(
        self: Rc<Self>,
        _params: cluster_session::GetCapabilitiesParams,
        mut results: cluster_session::GetCapabilitiesResults,
    ) -> Result<(), capnp::Error> {
        let response = self
            .session
            .get_capabilities_request()
            .send()
            .promise
            .await?;
        results.get().set_caps(response.get()?.get_caps()?)?;
        Ok(())
    }

    /// Routes gossip through the fault after each session refresh.
    async fn get_gossip(
        self: Rc<Self>,
        _params: cluster_session::GetGossipParams,
        mut results: cluster_session::GetGossipResults,
    ) -> Result<(), capnp::Error> {
        results
            .get()
            .set_gossip(capnp_rpc::new_client_from_rc(self));
        Ok(())
    }
}

impl gossip::Server for LeaveNotificationFault {
    /// Applies the configured fault to departures and forwards other gossip to the survivor.
    async fn gossip(
        self: Rc<Self>,
        params: gossip::GossipParams,
        _results: gossip::GossipResults,
    ) -> Result<(), capnp::Error> {
        let messages = params.get()?.get_messages()?;
        for message in messages.get_messages()?.iter() {
            let Ok(gossip_message::Topology(event)) = message.which() else {
                continue;
            };
            let event = event?;
            if event.get_event()? != topology_event::EventType::Remove {
                continue;
            }

            let attempt = self.attempts.get() + 1;
            self.attempts.set(attempt);
            match &self.fault {
                LeaveFault::DropNotification { count } if attempt <= *count => {
                    return Err(capnp::Error::failed(
                        "leave notification dropped by test".into(),
                    ));
                }
                LeaveFault::DropNotification { .. } => {}
                LeaveFault::LoseReply {
                    survivor,
                    survivor_peers,
                    leaving_peers,
                } => {
                    let node = event.get_node()?;
                    let node_id = read_node_id(node.get_id()?)?;
                    let incarnation = node.get_peer()?.get_membership_incarnation();
                    survivor
                        .mark_peer_left(node_id, incarnation)
                        .await
                        .expect("survivor saves the departure");

                    // Apply the survivor's saved departure as a delta before dropping the reply.
                    let key = UuidKey::from(node_id);
                    let departure = survivor_peers
                        .get_reg(&key)
                        .expect("read the survivor's peer store")
                        .expect("survivor saved the departing peer row");
                    leaving_peers
                        .apply_delta_chunk_update_mst(vec![(key, departure)], Vec::new())
                        .await
                        .expect("apply the survivor's departure record");

                    return Err(capnp::Error::failed("leave reply lost in test".into()));
                }
            }
        }

        let mut request = self.gossip.gossip_request();
        request.get().set_messages(messages)?;
        request.send().promise.await?;
        Ok(())
    }
}

local_test!(node_leave_retries_its_only_survivor_inproc, {
    let cluster = TestNode::new_cluster_inproc_with_config(2, churn_cluster_config())
        .await
        .expect("two-node cluster starts");
    let survivor = &cluster[0];
    let leaving = &cluster[1];
    TestNode::assert_cluster_size_all(&cluster, 2, "both nodes should be active").await;
    let fault = LeaveNotificationFault::install(
        leaving,
        survivor,
        LeaveFault::DropNotification { count: 1 },
    )
    .await;

    leaving
        .leave()
        .await
        .expect("retry should reach the survivor");

    assert_eq!(
        fault.attempts.get(),
        2,
        "the same peer must get a second attempt"
    );
    survivor
        .assert_cluster_size(1, "survivor should exclude the departed node")
        .await;
    assert!(
        !leaving
            .node
            .controllers
            .topology
            .peer_exists(leaving.id())
            .expect("read local membership after leave"),
        "the departing node should save its departure locally"
    );
});

local_test!(node_leave_keeps_membership_without_delivery, {
    let cluster = TestNode::new_cluster_inproc_with_config(2, churn_cluster_config())
        .await
        .expect("two-node cluster starts");
    let survivor = &cluster[0];
    let leaving = &cluster[1];
    TestNode::assert_cluster_size_all(&cluster, 2, "both nodes should be active").await;
    let fault = LeaveNotificationFault::install(
        leaving,
        survivor,
        LeaveFault::DropNotification { count: usize::MAX },
    )
    .await;

    let error = leaving
        .leave()
        .await
        .expect_err("leave should fail without delivery");

    assert_eq!(
        fault.attempts.get(),
        3,
        "leave should stop after three rounds"
    );
    assert!(
        error.extra().contains("leave notification dropped by test"),
        "leave should return the notification failure, got {error}"
    );

    // Without an accepted notification, neither node should save the departure.
    for node in &cluster {
        assert!(
            node.node
                .controllers
                .topology
                .peer_exists(leaving.id())
                .expect("read membership after failed leave"),
            "node {} should still see the departing node as a member",
            node.id()
        );
    }
});

local_test!(node_leave_finishes_when_sync_confirms_departure, {
    let cluster = TestNode::new_cluster_inproc_with_config(2, churn_cluster_config())
        .await
        .expect("two-node cluster starts");
    let survivor = &cluster[0];
    let leaving = &cluster[1];
    TestNode::assert_cluster_size_all(&cluster, 2, "both nodes should be active").await;
    let fault = LeaveNotificationFault::install(
        leaving,
        survivor,
        LeaveFault::LoseReply {
            survivor: Box::new(survivor.node.controllers.topology.clone()),
            survivor_peers: survivor.node.stores.peers.clone(),
            leaving_peers: leaving.node.stores.peers.clone(),
        },
    )
    .await;

    let tickets = &leaving.node.stores.local_sessions;
    assert!(
        tickets
            .get(survivor.id())
            .expect("read the saved join ticket")
            .is_some(),
        "the join should save a ticket"
    );

    leaving
        .leave()
        .await
        .expect("the synced departure should confirm the leave");

    assert_eq!(
        fault.attempts.get(),
        1,
        "the synced departure should prevent further sends"
    );
    assert!(
        tickets
            .get(survivor.id())
            .expect("read tickets after leave")
            .is_none(),
        "confirmed departure should clear local peer credentials"
    );
});
