use super::*;
use axum::body::to_bytes;
use http::StatusCode;
use mantissa_registry::{Action, Digest, GrantSpec};
use std::time::Duration;

use crate::server::headless::HeadlessNode;
use crate::store::replicated::registry_catalog::{HolderReplacement, RepositoryPlacement};

const REPOSITORY: &str = "test/guest";
const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

/// A valid OCI index gives holder tests one manifest to copy without pulling an image.
fn empty_index() -> serde_json::Result<Vec<u8>> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX_MEDIA_TYPE,
        "manifests": [],
    }))
}

/// Exercises the request dispatch shared by the TLS listener and holder transports.
async fn call(
    cluster: &RegistryCluster,
    grant: Uuid,
    method: Method,
    path: &str,
    body: Body,
) -> Result<Response, Box<dyn std::error::Error>> {
    let mut request = request(method, path, body)?;
    request
        .headers_mut()
        .insert(http::header::CONTENT_TYPE, INDEX_MEDIA_TYPE.parse()?);
    let (repository, operation) = Operation::parse(&request)?;
    let response = cluster
        .ingress(repository, operation, grant, request)
        .await?;

    Ok(response)
}

/// Waits for the reported grant to be usable at a different registry member.
async fn wait_for_grant(
    registry: &RegistryCluster,
    view: ClusterViewId,
    grant: Uuid,
) -> Result<(), Box<dyn std::error::Error>> {
    tokio::time::timeout(Duration::from_secs(12), async {
        let mut tick = tokio::time::interval(Duration::from_millis(20));
        loop {
            tick.tick().await;
            if registry
                .state
                .catalog
                .grant(&view.to_string(), grant)?
                .is_some()
            {
                return Ok::<_, mantissa_registry::Error>(());
            }
        }
    })
    .await??;

    Ok(())
}

/// Forces a cold reader to resolve a release from the surviving holder after the owner stops.
#[tokio::test]
async fn registry_pull_survives_owner_loss_before_gossip() -> Result<(), Box<dyn std::error::Error>>
{
    tokio::task::LocalSet::new()
        .run_until(async {
            let (mut owner, registry) = HeadlessNode::registry_fixture(51).await?;
            let view = registry.state.view.active_view();
            let spec = GrantSpec {
                repositories: [REPOSITORY.to_owned()].into(),
                actions: [Action::Push, Action::Pull].into(),
                expires_at: u64::MAX,
            };
            let (grant, _) = registry.state.catalog.create_grant(spec).await?;

            let (replica, backup) = HeadlessNode::registry_fixture(52).await?;
            let (mut reader, cold) = HeadlessNode::registry_fixture(53).await?;
            let token = owner.current_join_token().await?;
            replica
                .join_anchor_addr(&owner.client_addr(), &token)
                .await?;
            reader
                .join_anchor_addr(&owner.client_addr(), &token)
                .await?;
            wait_for_grant(&backup, view, grant).await?;
            wait_for_grant(&cold, view, grant).await?;

            let placement = RepositoryPlacement {
                revision: 0,
                owner: owner.id,
                required_replicas: 2,
                holders: [owner.id, replica.id].into(),
            };
            registry
                .state
                .catalog
                .install_placement(view, REPOSITORY, placement)
                .await?;
            owner.stop_runtime_background_tasks_for_test().await;
            reader.stop_runtime_background_tasks_for_test().await;

            let manifest = empty_index()?;
            let digest = Digest::of(&manifest);
            let path = format!("/v2/{REPOSITORY}/manifests/v1");
            let result = call(
                &registry,
                grant,
                Method::PUT,
                &path,
                Body::from(manifest.clone()),
            )
            .await?;

            assert_eq!(
                result.status(),
                StatusCode::CREATED,
                "the push requires a committed record on both holders"
            );

            let signature = serde_json::to_vec(&serde_json::json!({
                "schemaVersion": 2,
                "mediaType": INDEX_MEDIA_TYPE,
                "manifests": [],
                "subject": {
                    "mediaType": INDEX_MEDIA_TYPE,
                    "digest": digest,
                    "size": manifest.len(),
                },
            }))?;
            let signature_digest = Digest::of(&signature);
            let signature_path = format!("/v2/{REPOSITORY}/manifests/{signature_digest}");
            let result = call(
                &registry,
                grant,
                Method::PUT,
                &signature_path,
                Body::from(signature.clone()),
            )
            .await?;

            assert_eq!(
                result.status(),
                StatusCode::CREATED,
                "the signature is published before the owner stops"
            );
            assert!(
                backup
                    .state
                    .catalog
                    .is_published(view, REPOSITORY, digest)?,
                "the surviving holder has the publication before success reaches the client"
            );
            assert!(
                !cold.state.catalog.is_published(view, REPOSITORY, digest)?,
                "the reader missed ordinary catalog gossip"
            );

            owner.stop().await?;
            let response = call(&cold, grant, Method::GET, &path, Body::empty()).await?;

            assert_eq!(
                response.status(),
                StatusCode::OK,
                "the reader should find the live holder"
            );
            let body = to_bytes(response.into_body(), 4096).await?;
            assert_eq!(
                body.as_ref(),
                manifest,
                "the live holder sends the original manifest bytes"
            );

            let referrers_path = format!("/v2/{REPOSITORY}/referrers/{digest}");
            let response = call(&cold, grant, Method::GET, &referrers_path, Body::empty()).await?;

            assert_eq!(
                response.status(),
                StatusCode::OK,
                "the surviving holder can list attachments for the release"
            );
            let body = to_bytes(response.into_body(), 4096).await?;
            let index: serde_json::Value = serde_json::from_slice(&body)?;
            assert_eq!(
                index["manifests"][0]["digest"],
                signature_digest.to_string(),
                "the signature is discoverable through a cold reader"
            );

            let response = call(&cold, grant, Method::GET, &signature_path, Body::empty()).await?;

            assert_eq!(
                response.status(),
                StatusCode::OK,
                "the signature digest is readable from the surviving holder"
            );
            let body = to_bytes(response.into_body(), 4096).await?;
            assert_eq!(
                body.as_ref(),
                signature,
                "the live holder sends the original signature bytes"
            );
            assert!(
                cold.state.store.blob_size(REPOSITORY, digest)?.is_none(),
                "the reader does not store content locally"
            );

            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await
}

/// An old placement can arrive after both new holders activate but before
/// the coordinator records completion. Recovery must verify the copies again.
#[tokio::test]
async fn registry_resumes_interrupted_activation_after_a_holder_returns()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (survivor, coordinator) = HeadlessNode::registry_fixture(56).await?;
            let (spare, replica) = HeadlessNode::registry_fixture(57).await?;
            let (returning, original) = HeadlessNode::registry_fixture(58).await?;
            let view = coordinator.state.view.active_view();
            let plan = HolderReplacement {
                previous: RepositoryPlacement {
                    revision: 0,
                    owner: returning.id,
                    required_replicas: 2,
                    holders: [returning.id, survivor.id].into(),
                },
                next: RepositoryPlacement {
                    revision: 1,
                    owner: survivor.id,
                    required_replicas: 2,
                    holders: [survivor.id, spare.id].into(),
                },
            };

            // Block the spare's acknowledgement until both new holders see
            // the returning holder's independent write.
            let writer = replica.writer(REPOSITORY).lock().await;
            let catalog = &coordinator.state.catalog;
            let peer = &replica.state.catalog;
            let returning_catalog = &original.state.catalog;
            for holder in [catalog, peer, returning_catalog] {
                holder
                    .install_placement(view, REPOSITORY, plan.previous.clone())
                    .await?;
            }

            for holder in [catalog, peer] {
                holder.replace_placement(view, REPOSITORY, &plan).await?;
            }

            let token = survivor.current_join_token().await?;
            for node in [&spare, &returning] {
                node.join_anchor_addr(&survivor.client_addr(), &token)
                    .await?;
            }

            let mut tick = tokio::time::interval(Duration::from_millis(25));
            let conflicting = [plan.previous.clone(), plan.next.clone()].into();
            tokio::time::timeout(Duration::from_secs(12), async {
                for holder in [catalog, peer] {
                    while holder.placements(view, REPOSITORY)? != conflicting {
                        tick.tick().await;
                    }
                }

                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await
            .expect("both new holders must see the returning holder's placement")?;

            assert!(matches!(
                coordinator.local_placement(view, REPOSITORY),
                Err(Error::Unavailable)
            ));
            assert!(
                coordinator.repair_holders(view, REPOSITORY).await.is_err(),
                "activation must wait for the spare to acknowledge the placement"
            );
            assert_eq!(
                catalog.replacement_at(view, REPOSITORY, 0)?,
                Some((plan.clone(), false))
            );

            // Only the coordinator has these bytes. Choosing the newer revision
            // without replaying the inventory would leave the spare incomplete.
            let manifest = empty_index()?;
            let digest = coordinator.state.store.put_manifest(
                REPOSITORY,
                mantissa_registry::ManifestReference::Tag("v1"),
                INDEX_MEDIA_TYPE,
                &manifest,
            )?;
            assert!(replica.state.store.blob_size(REPOSITORY, digest)?.is_none());

            catalog
                .record_publication(view, REPOSITORY, Some("v1"), digest)
                .await?;
            drop(writer);

            let active = [plan.next.clone()].into();
            let completed = Some((plan, true));
            tokio::time::timeout(Duration::from_secs(12), async {
                for holder in [catalog, peer, returning_catalog] {
                    while holder.replacement_at(view, REPOSITORY, 0)? != completed
                        || holder.placements(view, REPOSITORY)? != active
                    {
                        tick.tick().await;
                    }
                }

                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await
            .expect("all three catalogs must agree on the completed replacement")?;

            assert!(
                replica.state.store.verify_blob(REPOSITORY, digest)?,
                "the spare must have the verified manifest after recovery"
            );

            Ok::<_, Box<dyn std::error::Error>>(())
        })
        .await
}

/// A child needs both a holder and the master key. Retirement must keep
/// the key for existing sessions until the last reference is deleted.
#[tokio::test]
async fn snapshot_key_follows_the_digest_across_registry_transitions()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::task::LocalSet::new()
        .run_until(async {
            let (node, registry) = HeadlessNode::registry_fixture(54).await?;
            let catalog = &registry.state.catalog;
            let view = registry.state.view.active_view();
            let repository = "snapshots/setup";
            let digest = Digest::of(b"saved workspace");
            let key = node.stores.secret_keyring.read().await.current_key_id();
            let placement = RepositoryPlacement {
                revision: 0,
                owner: node.id,
                required_replicas: 1,
                holders: [node.id].into(),
            };
            catalog
                .install_placement(view, repository, placement)
                .await?;
            catalog
                .stage_publication(view, repository, Some("v1"), digest, Some(key))
                .await?;

            registry.check_snapshot_keys(view).await?;
            let published = catalog.merge_snapshot(view)?;
            let repositories = catalog.retained_repositories(view)?;
            assert_eq!(repositories.len(), 1);
            assert!(repositories[0].manifests.contains(&digest));

            catalog.retire(view, repository, digest, Some(key)).await?;
            let retiring = catalog.merge_snapshot(view)?;
            assert_eq!(catalog.snapshot_key_ids(view)?, [key].into());
            assert!(
                published.clone().merge(retiring).is_err(),
                "ignored conflicting retirement"
            );

            catalog
                .record_deletion(view, repository, digest, true)
                .await?;
            let deleted = catalog.merge_snapshot(view)?;
            assert!(catalog.snapshot_key_ids(view)?.is_empty());
            assert!(
                deleted.merge(published).is_err(),
                "merged a deleted snapshot with a live copy"
            );

            // A member that never imported the encryption key must block
            // preparation even when every required holder has a copy.
            let unknown = Uuid::new_v4();
            catalog
                .stage_publication(
                    view,
                    repository,
                    Some("v2"),
                    Digest::of(b"next workspace"),
                    Some(unknown),
                )
                .await?;
            assert!(
                registry.check_snapshot_keys(view).await.is_err(),
                "accepted a missing master key"
            );

            let (worker, _) = HeadlessNode::registry_fixture(55).await?;
            let token = node.current_join_token().await?;
            let error = worker
                .join_anchor_addr(&node.client_addr(), &token)
                .await
                .expect_err("granted an unavailable snapshot key");
            assert!(error.to_string().contains("open snapshot keys"), "{error}");
            assert!(
                node.registries
                    .peers
                    .peer_value_unscoped(worker.id)
                    .is_none(),
                "failed join left the worker registered"
            );

            worker.shutdown().await?;
            node.shutdown().await?;
            Ok(())
        })
        .await
}
