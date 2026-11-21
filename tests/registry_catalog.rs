mod common;

use common::convergence::wait_until;
use common::testkit::TestNode;
use mantissa::cluster::ClusterViewId;
use mantissa::store::replicated::registry_catalog::{CatalogError, StorageCandidate};
use mantissa_protocol::sync::Domain;
use mantissa_registry::{Action, Digest, GrantReader, GrantSpec};
use std::time::Duration;

const REPOSITORY: &str = "apps/demo";

/// Reads the registry root through the same RPC late-join repair uses.
async fn catalog_root(node: &TestNode, view: ClusterViewId) -> capnp::Result<Option<Vec<u8>>> {
    let mut request = node.node.clients.cluster.sync.get_roots_for_view_request();
    view.write_capnp(request.get().init_req().init_view());
    let response = request.send().promise.await?;
    for root in response.get()?.get_roots()? {
        if root.get_domain()? == Domain::RegistryCatalog {
            return Ok(Some(root.get_root_digest()?.to_vec()));
        }
    }

    Ok(None)
}

// A late joiner reconstructs the catalog by range repair after missing every original hint.
local_test!(
    registry_catalog_repairs_ten_thousand_releases_without_layer_storage,
    {
        let first = TestNode::new_with_tick_ms(40).await;
        let topology = &first.node.controllers.topology;
        let view = topology.active_cluster_view();
        let catalog = topology.registry_catalog();
        let spec = GrantSpec {
            repositories: [REPOSITORY.to_owned()].into(),
            actions: [Action::Pull].into(),
            expires_at: u64::MAX,
        };
        let (grant, _) = catalog
            .create_grant(spec)
            .await
            .expect("create publisher grant");
        let targets = [first.id(), uuid::Uuid::new_v4()]
            .into_iter()
            .map(|node| StorageCandidate {
                node,
                available_bytes: 1024,
                failure_domain: None,
            })
            .collect::<Vec<_>>();
        let placement = catalog
            .plan_placement(view, REPOSITORY, 100, &targets)
            .await
            .expect("plan storage for the repository");

        for release in 0..10_000 {
            let tag = format!("v{release}");
            let digest = Digest::of(tag.as_bytes());
            catalog
                .record_publication(view, REPOSITORY, Some(&tag), digest)
                .await
                .expect("record release metadata without storing layer bytes");
        }
        let expected = catalog_root(&first, view)
            .await
            .expect("source catalog root");
        let joiner = TestNode::new_with_tick_ms(40).await;
        joiner
            .join(&first)
            .await
            .expect("join the existing cluster");
        assert!(
            wait_until(
                Duration::from_secs(30),
                Duration::from_millis(20),
                || async { catalog_root(&joiner, view).await.ok() == Some(expected.clone()) }
            )
            .await,
            "late joiner must converge on the full catalog tree"
        );

        let receiver = joiner.node.controllers.topology.registry_catalog();
        let tag = "v9999";
        let expected = Digest::of(tag.as_bytes());
        assert_eq!(
            receiver
                .resolve_tag(view, REPOSITORY, tag)
                .expect("resolve repaired release"),
            Some(expected),
            "range repair transfers the final release binding"
        );
        assert_eq!(
            receiver
                .placements(view, REPOSITORY)
                .expect("read repaired placement"),
            [placement].into(),
            "placement reaches nodes that hold no content"
        );
        assert!(
            receiver
                .grant(&view.to_string(), grant)
                .expect("read repaired grant")
                .is_some(),
            "the late joiner can authorize the replicated grant"
        );

        assert!(catalog.revoke_grant(grant).await.expect("revoke the grant"));
        assert!(
            wait_until(
                Duration::from_secs(5),
                Duration::from_millis(20),
                || async {
                    receiver
                        .grant(&view.to_string(), grant)
                        .ok()
                        .flatten()
                        .is_some_and(|record| record.revoked)
                }
            )
            .await,
            "revocation must converge on the other node"
        );
    }
);

// Partitions can accept different digests independently, while in-view readers see the conflict.
local_test!(
    registry_catalog_keeps_competing_tag_and_placement_records,
    {
        let first = TestNode::new_with_tick_ms(40).await;
        let second = TestNode::new_with_tick_ms(40).await;
        let first_topology = &first.node.controllers.topology;
        let second_topology = &second.node.controllers.topology;
        let view = first_topology.active_cluster_view();
        let first_catalog = first_topology.registry_catalog();
        let second_catalog = second_topology.registry_catalog();
        let first_digest = Digest::of(b"first release");
        let second_digest = Digest::of(b"independent release");
        for (catalog, digest, node) in [
            (first_catalog, first_digest, first.id()),
            (second_catalog, second_digest, second.id()),
        ] {
            catalog
                .record_publication(view, REPOSITORY, Some("v1"), digest)
                .await
                .expect("bind v1 independently");
            catalog
                .record_publication(view, REPOSITORY, Some("v1"), digest)
                .await
                .expect("retry the same digest");
            catalog
                .plan_placement(
                    view,
                    REPOSITORY,
                    0,
                    &[
                        StorageCandidate {
                            node,
                            available_bytes: 1024,
                            failure_domain: None,
                        },
                        StorageCandidate {
                            node: uuid::Uuid::new_v4(),
                            available_bytes: 1024,
                            failure_domain: None,
                        },
                    ],
                )
                .await
                .expect("choose holders independently");
        }

        assert!(
            matches!(
                first_catalog
                    .record_publication(view, REPOSITORY, Some("v1"), second_digest)
                    .await,
                Err(CatalogError::ImmutableTag)
            ),
            "a local overwrite of an existing version is rejected"
        );
        second.join(&first).await.expect("heal the partition");
        assert!(
            wait_until(
                Duration::from_secs(15),
                Duration::from_millis(20),
                || async {
                    first_catalog
                        .tag_targets(view, REPOSITORY, "v1")
                        .is_ok_and(|targets| targets.len() == 2)
                        && second_catalog
                            .placements(view, REPOSITORY)
                            .is_ok_and(|placements| placements.len() == 2)
                }
            )
            .await,
            "catalog repair retains both independently selected versions and placements"
        );

        assert!(
            matches!(
                first_catalog.resolve_tag(view, REPOSITORY, "v1"),
                Err(CatalogError::TagConflict)
            ),
            "an ambiguous tag reports a conflict"
        );
        for digest in [first_digest, second_digest] {
            assert!(
                first_catalog
                    .is_published(view, REPOSITORY, digest)
                    .expect("read digest publication"),
                "pinning a digest remains possible"
            );
        }
    }
);
