#[macro_use]
mod common;

use anyhow::{Context, Result};
use common::convergence::wait_until;
use common::testkit::TestNode;
use mantissa::network::claims::NetworkAddressRecord;
use mantissa::network::snat::ownership::domain;
use mantissa::network::types::NetworkSpecValue;
use mantissa_protocol::network::NetworkRealizationSelection;
use std::net::IpAddr;
use std::time::Duration;
use uuid::Uuid;

/// All publishers in this binary share the host namespace. Their controllers
/// exchange real records and RPCs while the privileged suite owns the kernel tests.
fn configure_control_plane() {
    static INITIALIZE: std::sync::Once = std::sync::Once::new();
    INITIALIZE.call_once(|| {
        let mut config = mantissa::config::global_config();
        config.network.provision_kernel_interfaces = false;
        config.network.wireguard.enabled = false;
        config.network.wireguard.manage_firewall = false;
        config.network.bpf.attach = false;
        config.network.nodeport.enabled = false;
        mantissa::config::set_global_config_with_source(
            config,
            mantissa::config::global_config_source(),
        );
    });
}

macro_rules! ownership_test {
    ($name:ident, $body:block) => {
        local_test!($name, {
            configure_control_plane();
            $body
        });
    };
}

/// Create a small reservation so a single lost or duplicated address changes the outcome.
async fn create(node: &TestNode, name: &str, prefix: &str) -> Result<NetworkSpecValue> {
    let mut request = node.node.clients.cluster.networks.create_request();
    let mut spec = request.get().init_spec();
    spec.set_name(name);
    spec.set_subnet_cidr("10.55.1.0/24");
    spec.set_realization(NetworkRealizationSelection::OnDemand);
    spec.init_snat_source_cidrs(1).set(0, prefix);
    let response = request.send().promise.await?;
    let network = Uuid::from_slice(response.get()?.get_network_id()?)?;
    node.node
        .registries
        .networks
        .get_spec(network)?
        .context("missing network after creation")
}

/// Ask the issuer for an address or spare range through the same RPC used by publishers.
async fn grant(
    node: &TestNode,
    spec: &NetworkSpecValue,
    holder: Uuid,
    ordinal: u64,
) -> Result<Option<(IpAddr, IpAddr)>> {
    let mut request = node.node.clients.cluster.networks.grant_snat_request();
    let mut input = request.get();
    input.set_network(spec.id.as_bytes());
    input.set_domain(domain(spec).as_bytes());
    input.set_holder(holder.as_bytes());
    input.set_ordinal(ordinal);
    input.set_incarnation(
        node.node
            .registries
            .peers
            .peer_value_unscoped(holder)
            .map_or(0, |peer| peer.membership.incarnation),
    );

    let response = request.send().promise.await?;
    if !response.get()?.has_grant() {
        return Ok(None);
    }
    let grant = response.get()?.get_grant()?;
    Ok(Some((
        grant.get_first()?.to_str()?.parse()?,
        grant.get_last()?.to_str()?.parse()?,
    )))
}

/// Deliver a real address-store delta while controlling which member has seen it.
async fn sync_addresses(from: &TestNode, to: &TestNode) -> Result<()> {
    let (claims, tombstones) = from.node.stores.network_addresses.load_all_regs()?;
    to.node
        .stores
        .network_addresses
        .apply_delta_chunk_update_mst(claims, tombstones)
        .await?;
    Ok(())
}

/// Wait until a peer can handle an ownership request against the replicated specification.
async fn wait_for_spec(node: &TestNode, spec: &NetworkSpecValue) {
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                node.node
                    .registries
                    .networks
                    .get_spec(spec.id)
                    .is_ok_and(|value| value.is_some())
            }
        )
        .await,
        "the second owner must receive the overlay specification"
    );
}

/// Spend both addresses, then recover the departing member's address through the public API.
async fn recover_departing_source(evict: bool) -> Result<()> {
    let cluster = TestNode::new_cluster_inproc(2).await?;
    TestNode::assert_cluster_size_all(&cluster, 2, "both initial address owners").await;
    let survivor = &cluster[0];
    let departing = &cluster[1];
    let spec = create(survivor, "small-reservation", "10.55.1.42/31").await?;
    wait_for_spec(departing, &spec).await;

    let first = grant(survivor, &spec, survivor.id(), 1)
        .await?
        .context("survivor's source")?;
    let second = grant(departing, &spec, departing.id(), 1)
        .await?
        .context("departing member's source")?;
    assert_ne!(
        first, second,
        "the two owners must start with distinct addresses"
    );
    assert_eq!(grant(survivor, &spec, survivor.id(), 2).await?, None);

    if evict {
        survivor.evict(departing.id()).await?;
        survivor.evict(departing.id()).await?;
    } else {
        departing.leave().await?;
    }

    assert_eq!(
        grant(survivor, &spec, survivor.id(), 2).await?,
        Some(second),
        "a cooperative departure must return the idle source to the surviving owner"
    );
    assert_eq!(
        grant(survivor, &spec, survivor.id(), 3).await?,
        None,
        "replaying a departure must not create another address"
    );
    Ok(())
}

ownership_test!(graceful_leave_returns_the_last_source_in_a_small_overlay, {
    recover_departing_source(false)
        .await
        .expect("recover the departing member's address");
});

ownership_test!(reachable_eviction_returns_an_idle_address_once, {
    recover_departing_source(true)
        .await
        .expect("recover the evicted member's address");
});

ownership_test!(forced_eviction_leaves_an_unacknowledged_address_reserved, {
    let mut cluster = TestNode::new_cluster_inproc(2)
        .await
        .expect("start two owners");
    TestNode::assert_cluster_size_all(&cluster, 2, "both initial address owners").await;
    let mut departing = cluster.pop().expect("second member");
    let survivor = &cluster[0];
    let spec = create(survivor, "partitioned-owner", "10.55.1.42/31")
        .await
        .expect("create overlay");
    wait_for_spec(&departing, &spec).await;
    for node in [survivor, &departing] {
        assert!(
            grant(node, &spec, node.id(), 1)
                .await
                .expect("reserve local source")
                .is_some()
        );
    }

    departing
        .stop()
        .await
        .expect("disconnect the second member");
    survivor
        .evict(departing.id())
        .await
        .expect("evict the disconnected owner");
    assert_eq!(
        grant(survivor, &spec, survivor.id(), 2)
            .await
            .expect("inspect remaining capacity"),
        None,
        "eviction alone cannot prove that the other publisher stopped"
    );
});

ownership_test!(
    independent_publishers_can_join_after_using_different_overlays,
    {
        let left = TestNode::new().await;
        let right = TestNode::new().await;
        let first = create(&left, "billing", "10.55.1.42/32")
            .await
            .expect("create billing");
        let second = create(&right, "orders", "10.55.1.42/32")
            .await
            .expect("create orders");
        for (node, spec) in [(&left, &first), (&right, &second)] {
            assert!(
                grant(node, spec, node.id(), 1)
                    .await
                    .expect("reserve standalone address")
                    .is_some()
            );
        }

        right
            .join(&left)
            .await
            .expect("address history on unrelated overlays must allow admission");
        wait_for_spec(&right, &first).await;
        wait_for_spec(&left, &second).await;
    }
);

ownership_test!(
    independent_histories_converge_after_both_publishers_used_the_same_address,
    {
        let first = TestNode::new().await;
        let second = TestNode::new().await;
        let left = create(&first, "shared", "10.55.1.40/30")
            .await
            .expect("create the first overlay");
        let right = create(&second, "shared", "10.55.1.40/30")
            .await
            .expect("create the second overlay");
        let left_source = grant(&first, &left, first.id(), 1)
            .await
            .expect("use the first overlay");
        let right_source = grant(&second, &right, second.id(), 1)
            .await
            .expect("use the second overlay");
        assert!(left_source.is_some());
        assert_eq!(
            left_source, right_source,
            "this test requires an actual address collision"
        );

        second
            .join(&first)
            .await
            .expect("join the independent publishers");
        let selected = if domain(&left) < domain(&right) {
            &left
        } else {
            &right
        };
        for node in [&first, &second] {
            assert!(
                wait_until(
                    Duration::from_secs(30),
                    Duration::from_millis(50),
                    || async {
                        node.node
                            .registries
                            .networks
                            .get_spec(left.id)
                            .is_ok_and(|value| {
                                value.is_some_and(|spec| spec.snat_owners == selected.snat_owners)
                            })
                    }
                )
                .await,
                "both members must choose the same original owners"
            );
        }

        let (donor, borrower) = if selected.snat_owners[0] == first.id() {
            (&first, &second)
        } else {
            (&second, &first)
        };
        let original = left_source
            .expect("the first publisher received a single address")
            .0;
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    grant(donor, selected, borrower.id(), 1)
                        .await
                        .is_ok_and(|offer| offer.is_some())
                }
            )
            .await,
            "the owner of the surviving history must be able to transfer a free range"
        );
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    grant(borrower, selected, borrower.id(), 1)
                        .await
                        .is_ok_and(|range| range.is_some_and(|(address, _)| address != original))
                }
            )
            .await,
            "the old publisher must be able to acquire a different address after withdrawal"
        );
    }
);

ownership_test!(
    an_eviction_preserves_a_transfer_the_survivor_has_not_seen,
    {
        let a = TestNode::new().await;
        let b = TestNode::new().await;
        b.join(&a).await.expect("admit the second original owner");
        let spec = create(&a, "unseen-transfer", "10.55.1.40/29")
            .await
            .expect("create the overlay");
        wait_for_spec(&b, &spec).await;

        let c = TestNode::new().await;
        c.join(&b)
            .await
            .expect("admit a third node through the second owner");
        wait_for_spec(&c, &spec).await;
        for member in [&a, &b, &c] {
            member.node.stop_cluster_background_tasks();
        }

        let before = a
            .node
            .stores
            .network_addresses
            .root_digest()
            .await
            .expect("read A's ledger root");
        let delegated = grant(&b, &spec, c.id(), 1)
            .await
            .expect("delegate part of B's share to C")
            .expect("B can transfer a range");

        // Deliver the donor's grant to its recipient while A is still partitioned.
        sync_addresses(&b, &c)
            .await
            .expect("deliver the transfer to C");
        assert_eq!(
            a.node
                .stores
                .network_addresses
                .root_digest()
                .await
                .expect("read A's unchanged root"),
            before,
            "A must still be missing B's transfer when eviction starts"
        );
        let (first, replay) = tokio::join!(a.evict(b.id()), c.evict(b.id()));
        first.expect("A may evict B with incomplete address history");
        replay.expect("C may concurrently observe the same departure");

        let mut addresses = std::collections::BTreeSet::new();
        for ordinal in 1..=8 {
            if let Some((source, _)) = grant(&a, &spec, a.id(), ordinal)
                .await
                .expect("spend A's remaining space")
            {
                assert!(
                    source < delegated.0 || source > delegated.1,
                    "C still owns this range"
                );
                assert!(
                    addresses.insert(source),
                    "each source must be issued at most once"
                );
            }
        }
        assert!(
            addresses.len() >= 4,
            "A must keep its original four addresses"
        );
        a.evict(b.id()).await.expect("replay B's departure");
        assert!(
            grant(&a, &spec, a.id(), 9)
                .await
                .expect("check for duplicate returns")
                .is_none()
        );

        let mut retained = std::collections::BTreeSet::new();
        for ordinal in 1..=8 {
            if let Some((source, _)) = grant(&c, &spec, c.id(), ordinal)
                .await
                .expect("spend C's remaining space")
            {
                assert!(
                    addresses.insert(source),
                    "the survivor and C must use distinct addresses"
                );
                retained.insert(source);
            }
        }
        assert!(
            retained.contains(&delegated.0) && retained.contains(&delegated.1),
            "C must retain both addresses it received before eviction"
        );
        assert_eq!(
            addresses.len(),
            8,
            "a cooperative departure must account for the whole reservation"
        );
    }
);

ownership_test!(a_rejoined_publisher_needs_a_fresh_transfer, {
    let a = TestNode::new().await;
    let b = TestNode::new().await;
    b.join(&a).await.expect("join the first owner");
    let spec = create(&a, "rejoined-owner", "10.55.1.40/30")
        .await
        .expect("create the overlay");
    wait_for_spec(&b, &spec).await;
    let former = grant(&b, &spec, b.id(), 1)
        .await
        .expect("publish before leaving")
        .expect("old address");
    b.leave().await.expect("return B's share");
    assert!(
        wait_until(
            Duration::from_secs(15),
            Duration::from_millis(25),
            || async { !a.list_ids().await.contains(&b.id()) }
        )
        .await,
        "the survivor must apply the leave before admitting a new membership"
    );
    b.join(&a)
        .await
        .expect("rejoin with a new membership incarnation");

    assert_eq!(
        grant(&b, &spec, b.id(), 1)
            .await
            .expect("retry the old request"),
        None,
        "restarting the request sequence must not restore a returned address"
    );
    let transferred = grant(&a, &spec, b.id(), 1)
        .await
        .expect("lend new capacity to B")
        .expect("new transfer");
    assert!(
        wait_until(
            Duration::from_secs(30),
            Duration::from_millis(50),
            || async {
                grant(&b, &spec, b.id(), 1).await.is_ok_and(|value| {
                    value.is_some_and(|(source, _)| {
                        source >= transferred.0 && source <= transferred.1
                    })
                })
            }
        )
        .await,
        "B must be able to publish from the new grant"
    );
    for ordinal in 1..=4 {
        if let Some((source, _)) = grant(&a, &spec, a.id(), ordinal)
            .await
            .expect("use the survivor's share")
        {
            assert!(source < transferred.0 || source > transferred.1);
        }
    }
    assert_eq!(
        former.0, former.1,
        "the original grant must have been a published address"
    );
});

ownership_test!(
    a_departed_founder_does_not_block_an_independent_overlay_merge,
    {
        let left = TestNode::new().await;
        let right = TestNode::new().await;
        let name = "departed-founder";
        let first = create(&left, name, "10.55.1.40/29")
            .await
            .expect("create the first overlay");
        let second = create(&right, name, "10.55.1.40/29")
            .await
            .expect("create the second overlay");
        for (node, spec) in [(&left, &first), (&right, &second)] {
            assert!(
                grant(node, spec, node.id(), 1)
                    .await
                    .expect("publish before departure")
                    .is_some()
            );
        }

        let (mut founder, original, other, selected) = if domain(&first) > domain(&second) {
            (left, &first, right, &second)
        } else {
            (right, &second, left, &first)
        };
        let successor = TestNode::new().await;
        let survivor = &successor;
        survivor
            .join(&founder)
            .await
            .expect("join the first owner before its departure");
        wait_for_spec(survivor, original).await;
        assert!(
            grant(&founder, original, survivor.id(), 1)
                .await
                .expect("give the survivor a range")
                .is_some()
        );
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    grant(survivor, original, survivor.id(), 1)
                        .await
                        .is_ok_and(|value| value.is_some())
                }
            )
            .await,
            "the successor must have used the history that will be retired"
        );
        founder
            .leave()
            .await
            .expect("return the founder's remaining capacity");
        founder.stop().await.expect("disconnect the founder");
        other
            .join(survivor)
            .await
            .expect("admit the independent publisher while the founder is offline");

        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    survivor
                        .node
                        .registries
                        .networks
                        .get_spec(original.id)
                        .is_ok_and(|spec| {
                            spec.is_some_and(|spec| domain(&spec) == domain(selected))
                        })
                        && grant(&other, selected, survivor.id(), 1)
                            .await
                            .is_ok_and(|v| v.is_some())
                        && grant(survivor, selected, survivor.id(), 1)
                            .await
                            .is_ok_and(|v| v.is_some())
                }
            )
            .await,
            "the saved departure must let the survivor publish while its founder is offline"
        );
    }
);

ownership_test!(
    survivors_create_overlays_and_admit_publishers_while_the_first_node_is_offline,
    {
        let mut first = TestNode::new().await;
        let survivor = TestNode::new().await;
        survivor
            .join(&first)
            .await
            .expect("admit the second publisher");
        first.node.stop_cluster_background_tasks();
        first.stop().await.expect("disconnect the original member");

        let new = TestNode::new().await;
        new.join(&survivor)
            .await
            .expect("join through a surviving member");
        let detector = survivor.node.registries.peers.health_monitor();
        detector.handle_down_event(
            first.id(),
            first
                .node
                .registries
                .peers
                .health_monitor()
                .local_incarnation(),
        );

        let spec = create(&survivor, "surviving-publishers", "10.55.1.40/29")
            .await
            .expect("create an overlay without the first node");
        assert_eq!(
            spec.snat_owners,
            vec![survivor.id(), new.id()],
            "a newly created overlay should use its capacity on the surviving members"
        );
        wait_for_spec(&new, &spec).await;
        let local = grant(&survivor, &spec, survivor.id(), 1)
            .await
            .expect("allocate on the survivor")
            .expect("local share");
        let remote = grant(&new, &spec, new.id(), 1)
            .await
            .expect("allocate on the new member")
            .expect("second share");
        assert_ne!(
            local, remote,
            "both active members must be able to publish independently"
        );
    }
);

ownership_test!(
    split_views_merge_after_both_created_and_used_the_same_overlay,
    {
        let members = TestNode::new_cluster_inproc(2)
            .await
            .expect("start both members");
        let left = &members[0];
        let right = &members[1];
        let (_, left_view, right_view) =
            common::cluster_views::split_two_node_cluster(left, right).await;
        let first = create(left, "split-payments", "10.55.1.40/29")
            .await
            .expect("create the left overlay");
        let second = create(right, "split-payments", "10.55.1.40/29")
            .await
            .expect("create the right overlay");
        assert!(
            grant(left, &first, right.id(), 1)
                .await
                .expect("check a request from the other view")
                .is_none(),
            "a stale request from before the split cannot take capacity across views"
        );

        let a = grant(left, &first, left.id(), 1)
            .await
            .expect("publish in the left view")
            .expect("left source");
        let b = grant(right, &second, right.id(), 1)
            .await
            .expect("publish in the right view")
            .expect("right source");
        assert_eq!(
            a, b,
            "the two isolated views must have used the same address"
        );

        common::cluster_views::merge_cluster_views(right, right_view, left_view).await;
        let (owner, borrower, spec) = if domain(&first) < domain(&second) {
            (left, right, &first)
        } else {
            (right, left, &second)
        };
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    grant(owner, spec, borrower.id(), 1)
                        .await
                        .is_ok_and(|value| value.is_some())
                        && grant(borrower, spec, borrower.id(), 1)
                            .await
                            .is_ok_and(|value| value.is_some_and(|(source, _)| source != a.0))
                }
            )
            .await,
            "after the view merge both publishers must obtain distinct addresses"
        );
    }
);

ownership_test!(
    an_unreachable_recipient_keeps_its_old_overlay_isolated_until_it_withdraws,
    {
        let first = TestNode::new().await;
        let second = TestNode::new().await;
        let left = create(&first, "waiting-for-owner", "10.55.1.40/29")
            .await
            .expect("create the first overlay");
        let right = create(&second, "waiting-for-owner", "10.55.1.40/29")
            .await
            .expect("create the second overlay");
        for (node, spec) in [(&first, &left), (&second, &right)] {
            assert!(
                grant(node, spec, node.id(), 1)
                    .await
                    .expect("publish in isolation")
                    .is_some()
            );
        }
        let (issuer, previous, winner, selected) = if domain(&left) > domain(&right) {
            (&first, &left, &second, &right)
        } else {
            (&second, &right, &first, &left)
        };
        let recipient = TestNode::new().await;
        recipient
            .join(issuer)
            .await
            .expect("admit the recipient before the merge");
        wait_for_spec(&recipient, previous).await;
        issuer.node.stop_cluster_background_tasks();
        recipient.node.stop_cluster_background_tasks();
        assert!(
            grant(issuer, previous, recipient.id(), 1)
                .await
                .expect("reserve the recipient's range")
                .is_some()
        );
        sync_addresses(issuer, &recipient)
            .await
            .expect("deliver the grant before the partition");
        assert!(
            grant(&recipient, previous, recipient.id(), 1)
                .await
                .expect("publish on the isolated recipient")
                .is_some()
        );

        // Only the issuer learns about the competing history. The recipient can
        // still publish, so the issuer's own withdrawal cannot complete the merge.
        let outward = issuer.make_peer_control_plane_unreachable(&recipient).await;
        let inward = recipient.make_peer_control_plane_unreachable(issuer).await;
        sync_addresses(winner, issuer)
            .await
            .expect("deliver the competing history to its issuer");
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    issuer
                        .node
                        .stores
                        .network_addresses
                        .load_all()
                        .is_ok_and(|(rows, _)| {
                            rows.iter()
                                .flat_map(|(_, row)| row.as_slice())
                                .any(|record| matches!(record, NetworkAddressRecord::Withdrawal(_)))
                        })
                }
            )
            .await,
            "the issuer must save its withdrawal after learning about the other history, records {:?}",
            issuer.node.stores.network_addresses.load_all()
        );
        assert_eq!(
            issuer
                .node
                .registries
                .networks
                .get_spec(previous.id)
                .expect("read the issuer's overlay")
                .map(|spec| domain(&spec)),
            Some(domain(previous)),
            "the issuer cannot adopt the selected history while its recipient is isolated"
        );
        assert!(
            grant(&recipient, previous, recipient.id(), 2)
                .await
                .expect("use the isolated range")
                .is_some()
        );
        assert!(
            grant(winner, selected, winner.id(), 2)
                .await
                .expect("use the selected range")
                .is_some()
        );

        issuer.restore_peer_control_plane(&recipient, outward).await;
        recipient.restore_peer_control_plane(issuer, inward).await;
        sync_addresses(issuer, &recipient)
            .await
            .expect("reconnect the isolated recipient");
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(50),
                || async {
                    if sync_addresses(&recipient, issuer).await.is_err() {
                        return false;
                    }
                    issuer
                        .node
                        .registries
                        .networks
                        .get_spec(previous.id)
                        .is_ok_and(|value| {
                            value.is_some_and(|spec| domain(&spec) == domain(selected))
                        })
                }
            )
            .await,
            "the issuer can switch once its last recipient confirms withdrawal"
        );
    }
);
