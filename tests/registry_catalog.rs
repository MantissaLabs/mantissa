mod common;

use common::convergence::wait_until;
use common::testkit::TestNode;
use mantissa::cluster::ClusterViewId;
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{
    ServicePreviousGeneration, ServiceSpecValue, TaskTemplateSpecValue,
};
use mantissa::store::replicated::registry_catalog::{CatalogError, StorageCandidate};
use mantissa::topology::peers::NodeReadiness;
use mantissa_protocol::sync::Domain;
use mantissa_registry::{
    Action, ContentStore, Digest, GrantReader, GrantSpec, Limits, ManifestReference,
};
use mantissa_store::uuid_key::UuidKey;
use std::time::Duration;

const REPOSITORY: &str = "apps/demo";

/// Reads the registry root through the same RPC late-join repair uses.
async fn catalog_root(node: &HeadlessNode, view: ClusterViewId) -> capnp::Result<Option<Vec<u8>>> {
    let mut request = node.clients.cluster.sync.get_roots_for_view_request();
    view.write_capnp(request.get().init_req().init_view());
    let response = request.send().promise.await?;
    for root in response.get()?.get_roots()? {
        if root.get_domain()? == Domain::RegistryCatalog {
            return Ok(Some(root.get_root_digest()?.to_vec()));
        }
    }

    Ok(None)
}

/// Uses the local admin capability that serves the CLI retirement check.
async fn check_retirement(node: &HeadlessNode, images: &[String]) -> capnp::Result<Vec<String>> {
    let mut request = node
        .clients
        .cluster
        .registry_admin
        .check_retirement_request();
    let count = images.len() as u32;
    let mut input = request.get().init_images(count);
    for (index, image) in (0..count).zip(images) {
        input.set(index, image.as_str());
    }

    let response = request.send().promise.await?;
    response
        .get()?
        .get_in_use()?
        .iter()
        .map(|image| Ok(image?.to_string()?))
        .collect()
}

/// Uses the local admin operation to record deletion after checking all saved references.
async fn reclaim_retired(node: &HeadlessNode, images: &[String]) -> capnp::Result<()> {
    let mut request = node
        .clients
        .cluster
        .registry_admin
        .reclaim_retired_request();
    let mut input = request.get().init_images(images.len() as u32);
    for (index, image) in (0..).zip(images) {
        input.set(index, image.as_str());
    }

    request.send().promise.await?;

    Ok(())
}

/// Saves the retiring image only in the previous service generation used for rollback.
async fn save_service_rollback(node: &HeadlessNode, reference: String) {
    let mut previous_template: TaskTemplateSpecValue = serde_json::from_value(serde_json::json!({
        "name": "web",
        "replicas": 1,
        "execution": {
            "image": reference,
            "cpu_millis": 100,
            "memory_bytes": 67_108_864,
        },
    }))
    .expect("build the previous service template");
    let previous = ServiceSpecValue::new(
        uuid::Uuid::new_v4(),
        "release",
        "retirement-rollback",
        vec![previous_template.clone()],
        Vec::new(),
    );
    let snapshot = ServicePreviousGeneration::from_service(&previous);

    previous_template.execution.image = "alpine:stable".to_owned();
    let mut current = ServiceSpecValue::new(
        uuid::Uuid::new_v4(),
        "release",
        "retirement-rollback",
        vec![previous_template],
        Vec::new(),
    );
    current.previous_generation = Some(snapshot);
    node.registries
        .services
        .upsert(current)
        .await
        .expect("save the service rollback on a node without the image");
}

/// Holds a standalone test node in a readiness state without racing a live join sync.
async fn set_local_readiness(node: &HeadlessNode, readiness: NodeReadiness) {
    let mut local = node
        .registries
        .peers
        .peer_value_unscoped(node.id)
        .expect("read the node's membership record");
    local.readiness = readiness;
    node.stores
        .peers
        .upsert(&UuidKey::from(node.id), local)
        .await
        .expect("save the node's readiness state");
}

// Keeps stale registry and workload state out of admission while a member is catching up.
local_test!(registry_syncing_member_cannot_accept_new_workloads, {
    const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

    let directory = tempfile::tempdir().expect("registry directory");
    let store = ContentStore::open(directory.path(), Limits::default()).expect("open registry");
    let node = HeadlessNode::new_tcp_with_registry(store)
        .await
        .expect("start registry member");
    let catalog = node.controllers.topology.registry_catalog();
    let view = node.controllers.topology.active_cluster_view();

    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE,
        "manifests": [],
    }))
    .expect("encode the manifest");
    let digest = Digest::of(&manifest);
    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned()].into(),
            actions: [Action::Pull, Action::Push].into(),
            expires_at: u64::MAX,
        })
        .await
        .expect("grant push and pull access");
    let path = format!("/v2/{REPOSITORY}/manifests/{digest}");
    let publish_status = std::cell::Cell::new(None);
    assert!(
        wait_until(
            Duration::from_secs(5),
            Duration::from_millis(25),
            || async {
                let publish = axum::extract::Request::put(path.as_str())
                    .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
                    .body(axum::body::Body::from(manifest.clone()))
                    .expect("build the initial manifest publication");
                let response = node
                    .registry_request_for_test(grant, publish)
                    .await
                    .expect("publish on one member");
                let status = response.status();
                publish_status.set(Some(status));

                status == http::StatusCode::CREATED
            }
        )
        .await,
        "the single-node registry should publish once it advertises storage capacity, got {:?}",
        publish_status.get()
    );

    set_local_readiness(&node, NodeReadiness::syncing(node.id, 1)).await;

    let mut submission = node.clients.cluster.task.start_request();
    let mut task = submission.get().init_request();
    task.set_name("syncing-submission");
    task.set_image("alpine:3.20");
    task.set_cpu_millis(100);
    task.set_memory_bytes(64 * 1024 * 1024);
    let result = submission.send().promise.await;
    let Err(error) = result else {
        panic!("a syncing member accepted a new workload");
    };
    assert!(
        error.to_string().contains("still syncing with the cluster"),
        "the submission should explain why it was refused: {error}"
    );

    let admission = admission_check(&node, grant, &path).await;
    assert_eq!(
        admission.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "a syncing image holder must not approve new use"
    );
    let download = node
        .read_registry_for_test(grant, &path)
        .await
        .expect("receive a response while the image holder syncs");
    assert_eq!(
        download.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "a syncing image holder must wait for deletion decisions before serving its files"
    );

    catalog
        .retire(view, REPOSITORY, digest, None)
        .await
        .expect("mark the digest for retirement");
    let images = [format!("{REPOSITORY}@{digest}")];
    let incomplete = check_retirement(&node, &images)
        .await
        .expect_err("a syncing member cannot confirm retirement");
    assert!(
        incomplete
            .to_string()
            .contains("still syncing with the cluster")
    );

    set_local_readiness(&node, NodeReadiness::ready(node.id, 2)).await;

    let submission = node
        .hold_workload_submission_for_test()
        .expect("ready members can accept new submissions");
    drop(submission);

    let admission = admission_check(&node, grant, &path).await;
    assert_eq!(
        admission.status(),
        http::StatusCode::CONFLICT,
        "a ready image holder applies the saved retirement decision"
    );
    let references = check_retirement(&node, &images)
        .await
        .expect("check retirement after readiness");
    assert!(
        references.is_empty(),
        "the refused submission saved no reference"
    );
});

// Verifies that joining with an old local file cannot restore a deleted release.
local_test!(
    registry_deleted_image_stays_hidden_when_a_node_joins_with_old_files,
    {
        const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

        let original_directory = tempfile::tempdir().expect("original registry directory");
        let returning_directory = tempfile::tempdir().expect("registry directory with old files");
        let original_store = ContentStore::open(original_directory.path(), Limits::default())
            .expect("original content store");
        let returning_store = ContentStore::open(returning_directory.path(), Limits::default())
            .expect("content store with old files");
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE,
            "manifests": [],
        }))
        .expect("encode the old manifest");
        let digest = returning_store
            .put_manifest(
                REPOSITORY,
                ManifestReference::Tag("v1"),
                MEDIA_TYPE,
                &manifest,
            )
            .expect("save an old copy before the node joins");
        let source = HeadlessNode::new_tcp_with_registry(original_store)
            .await
            .expect("start the original registry");
        let catalog = source.controllers.topology.registry_catalog();
        let (grant, _) = catalog
            .create_grant(GrantSpec {
                repositories: [REPOSITORY.to_owned()].into(),
                actions: [Action::Pull, Action::Push, Action::Delete].into(),
                expires_at: u64::MAX,
            })
            .await
            .expect("grant access to the repository");

        let tag = format!("/v2/{REPOSITORY}/manifests/v1");
        let digest_path = format!("/v2/{REPOSITORY}/manifests/{digest}");
        assert!(
            wait_until(
                Duration::from_secs(5),
                Duration::from_millis(25),
                || async {
                    let publish = axum::extract::Request::put(tag.as_str())
                        .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
                        .body(axum::body::Body::from(manifest.clone()))
                        .expect("build the manifest publication");
                    source
                        .registry_request_for_test(grant, publish)
                        .await
                        .is_ok_and(|response| response.status() == http::StatusCode::CREATED)
                }
            )
            .await,
            "publish the release once the source advertises registry capacity"
        );
        let signature = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": MEDIA_TYPE,
            "artifactType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "subject": {
                "mediaType": MEDIA_TYPE,
                "digest": digest.to_string(),
                "size": manifest.len(),
            },
            "manifests": [],
        }))
        .expect("encode the signature attachment metadata");
        let signature_digest = Digest::of(&signature);
        let signature_path = format!("/v2/{REPOSITORY}/manifests/{signature_digest}");
        let publish_signature = axum::extract::Request::put(signature_path.as_str())
            .header(http::header::CONTENT_TYPE, MEDIA_TYPE)
            .body(axum::body::Body::from(signature))
            .expect("build the signature publication");
        let published = source
            .registry_request_for_test(grant, publish_signature)
            .await
            .expect("publish the signature");
        assert_eq!(published.status(), http::StatusCode::CREATED);

        for path in [&signature_path, &digest_path] {
            let retire = axum::extract::Request::delete(path.as_str())
                .body(axum::body::Body::empty())
                .expect("build a retirement request");
            let retired = source
                .registry_request_for_test(grant, retire)
                .await
                .expect("retire the manifest");
            assert_eq!(
                retired.status(),
                http::StatusCode::ACCEPTED,
                "retire {path}"
            );
        }
        let signature = format!("{REPOSITORY}@{signature_digest}");
        let error = reclaim_retired(&source, std::slice::from_ref(&signature))
            .await
            .expect_err("an attachment cannot be deleted before checking its signed image");
        assert!(
            error
                .to_string()
                .contains("include the signature's retiring subject"),
            "the error explains which reference to include: {error}"
        );

        let batch = [format!("{REPOSITORY}@{digest}"), signature];
        assert!(
            wait_until(
                Duration::from_secs(8),
                Duration::from_millis(25),
                || async { reclaim_retired(&source, &batch).await.is_ok() }
            )
            .await,
            "the signature and signed image can be reclaimed after checking both"
        );

        let returning = HeadlessNode::new_tcp_with_registry(returning_store.clone())
            .await
            .expect("start the node with the old copy");
        let token = source
            .current_join_token()
            .await
            .expect("cluster join token");
        returning
            .join_anchor_addr(&source.client_addr(), &token)
            .await
            .expect("join the original cluster");

        assert!(
            wait_until(
                Duration::from_secs(10),
                Duration::from_millis(25),
                || async {
                    let ready = returning
                        .registries
                        .peers
                        .peer_readiness(returning.id)
                        .is_some_and(|readiness| readiness.is_ready());
                    let removed = returning_store
                        .blob_size(REPOSITORY, digest)
                        .is_ok_and(|size| size.is_none());

                    ready && removed
                }
            )
            .await,
            "the joining node must apply the saved deletion to its old copy"
        );

        for path in [&tag, &digest_path] {
            let result = returning
                .read_registry_for_test(grant, path)
                .await
                .expect("pull through the joining node");
            assert_eq!(
                result.status(),
                http::StatusCode::NOT_FOUND,
                "the old copy must stay hidden at {path}"
            );
        }
    }
);

// Verifies that equal catalog roots do not hide a damaged holder file.
local_test!(registry_repairs_corrupt_file_with_equal_catalog_roots, {
    const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

    let first_directory = tempfile::tempdir().expect("first registry directory");
    let second_directory = tempfile::tempdir().expect("second registry directory");
    let first_store =
        ContentStore::open(first_directory.path(), Limits::default()).expect("first content store");
    let second_store = ContentStore::open(second_directory.path(), Limits::default())
        .expect("second content store");
    let mut first = HeadlessNode::new_tcp_with_registry(first_store.clone())
        .await
        .expect("first registry member");
    let mut second = HeadlessNode::new_tcp_with_registry(second_store.clone())
        .await
        .expect("second registry member");
    let token = first
        .current_join_token()
        .await
        .expect("cluster join token");
    second
        .join_anchor_addr(&first.client_addr(), &token)
        .await
        .expect("join registry members");

    let catalog = first.controllers.topology.registry_catalog();
    let view = first.controllers.topology.active_cluster_view();
    let candidates = [first.id, second.id].map(|node| StorageCandidate {
        node,
        available_bytes: 1024,
        failure_domain: None,
    });
    catalog
        .plan_placement(view, REPOSITORY, 1, &candidates)
        .await
        .expect("record both holders");
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE,
        "manifests": [],
    }))
    .expect("encode release");
    let digest = Digest::of(&manifest);
    for store in [&first_store, &second_store] {
        store
            .put_manifest(
                REPOSITORY,
                ManifestReference::Tag("v1"),
                MEDIA_TYPE,
                &manifest,
            )
            .expect("write the original release to both holders");
    }
    catalog
        .record_publication(view, REPOSITORY, Some("v1"), digest)
        .await
        .expect("record the release");

    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                let root = catalog_root(&first, view).await.ok().flatten();
                root.is_some() && catalog_root(&second, view).await.ok().flatten() == root
            }
        )
        .await,
        "the two holders agree on catalog state before any damage occurs"
    );
    first.stop_runtime_background_tasks_for_test().await;
    second.stop_runtime_background_tasks_for_test().await;

    let files = second_directory.path().join("blobs/sha256");
    let file = std::fs::read_dir(files)
        .expect("read the replica's blob directory")
        .next()
        .expect("find the release file")
        .expect("read the release file entry")
        .path();
    std::fs::write(&file, vec![b'x'; manifest.len()])
        .expect("damage the replica without changing its length");
    assert_eq!(
        catalog_root(&first, view)
            .await
            .expect("source catalog root"),
        catalog_root(&second, view)
            .await
            .expect("replica catalog root"),
        "disk damage changes no catalog rows"
    );

    assert!(
        wait_until(
            Duration::from_secs(12),
            Duration::from_millis(25),
            || async { std::fs::read(&file).ok().as_deref() == Some(manifest.as_slice()) }
        )
        .await,
        "the daemon restores the original bytes from the other holder"
    );
});

// A returning holder can bring back an independent write of the original placement.
local_test!(registry_recovers_after_a_replaced_holder_returns, {
    let directory = tempfile::tempdir().expect("registry directories");
    let start = |name: &str| {
        let store = ContentStore::open(directory.path().join(name), Limits::default())
            .expect("open registry");
        HeadlessNode::new_tcp_with_registry(store)
    };
    let returning = start("returning").await.expect("start isolated holder");
    let survivor = start("survivor").await.expect("start surviving holder");
    let spare = start("spare").await.expect("start spare");
    let view = survivor.controllers.topology.active_cluster_view();

    // Both holders recorded the same decision before they could exchange their clocks.
    let candidates = [returning.id, survivor.id].map(|node| StorageCandidate {
        node,
        available_bytes: 1024,
        failure_domain: None,
    });
    for node in [&returning, &survivor] {
        node.controllers
            .topology
            .registry_catalog()
            .plan_placement(view, REPOSITORY, 1, &candidates)
            .await
            .expect("record the original holder set independently");
    }

    let token = survivor.current_join_token().await.expect("join token");
    spare
        .join_anchor_addr(&survivor.client_addr(), &token)
        .await
        .expect("join the spare");

    let expected = [survivor.id, spare.id].into();
    let has_replacement = |node: &HeadlessNode| {
        let catalog = node.controllers.topology.registry_catalog();
        let placements = catalog
            .placements(view, REPOSITORY)
            .expect("read placements");

        placements.len() == 1
            && placements
                .first()
                .is_some_and(|placement| placement.holders == expected)
    };
    assert!(
        wait_until(
            Duration::from_secs(15),
            Duration::from_millis(25),
            || async { has_replacement(&survivor) && has_replacement(&spare) }
        )
        .await,
        "the spare must replace the missing holder before it returns"
    );

    returning
        .join_anchor_addr(&survivor.client_addr(), &token)
        .await
        .expect("reconnect the original holder");

    assert!(
        wait_until(
            Duration::from_secs(15),
            Duration::from_millis(25),
            || async {
                let root = catalog_root(&survivor, view).await.ok().flatten();

                root.is_some()
                    && catalog_root(&returning, view).await.ok().flatten() == root
                    && catalog_root(&spare, view).await.ok().flatten() == root
                    && has_replacement(&survivor)
                    && has_replacement(&spare)
                    && has_replacement(&returning)
            }
        )
        .await,
        "all catalogs must converge on the verified holders after the old write arrives"
    );
});

// Replaces a failed owner while keeping retiring images available to accepted workloads.
local_test!(registry_replaces_a_failed_owner_and_preserves_retirement, {
    const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
    const OTHER_REPOSITORY: &str = "examples/shared";

    let first_directory = tempfile::tempdir().expect("first registry directory");
    let second_directory = tempfile::tempdir().expect("second registry directory");
    let spare_directory = tempfile::tempdir().expect("spare registry directory");
    let first_store =
        ContentStore::open(first_directory.path(), Limits::default()).expect("first content store");
    let second_store = ContentStore::open(second_directory.path(), Limits::default())
        .expect("second content store");
    let spare_store =
        ContentStore::open(spare_directory.path(), Limits::default()).expect("spare content store");
    let first = HeadlessNode::new_tcp_with_registry(first_store.clone())
        .await
        .expect("first node");
    let second = HeadlessNode::new_tcp_with_registry(second_store.clone())
        .await
        .expect("second node");
    let spare = HeadlessNode::new_tcp_with_registry(spare_store.clone())
        .await
        .expect("spare node");
    let token = first
        .current_join_token()
        .await
        .expect("cluster join token");
    for node in [&second, &spare] {
        node.join_anchor_addr(&first.client_addr(), &token)
            .await
            .expect("join the cluster");
    }

    let catalog = first.controllers.topology.registry_catalog();
    let view = first.controllers.topology.active_cluster_view();
    let candidates = [first.id, second.id].map(|node| StorageCandidate {
        node,
        available_bytes: 1024,
        failure_domain: None,
    });
    let initial = catalog
        .plan_placement(view, REPOSITORY, 1, &candidates)
        .await
        .expect("place the release on the initial holders");
    catalog
        .plan_placement(view, OTHER_REPOSITORY, 1, &candidates)
        .await
        .expect("place the shared image on the same image holders");
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE,
        "manifests": [],
    }))
    .expect("encode release");
    let digest = Digest::of(&manifest);
    for store in [&first_store, &second_store] {
        store
            .put_manifest(
                REPOSITORY,
                ManifestReference::Tag("v1"),
                MEDIA_TYPE,
                &manifest,
            )
            .expect("save the release to the initial holders");
        store
            .put_manifest(
                OTHER_REPOSITORY,
                ManifestReference::Tag("v1"),
                MEDIA_TYPE,
                &manifest,
            )
            .expect("save the same manifest in a separate repository");
    }
    catalog
        .record_publication(view, REPOSITORY, Some("v1"), digest)
        .await
        .expect("publish the release in the catalog");
    catalog
        .record_publication(view, OTHER_REPOSITORY, Some("v1"), digest)
        .await
        .expect("publish the release in the other repository");
    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned(), OTHER_REPOSITORY.to_owned()].into(),
            actions: [Action::Pull, Action::Delete].into(),
            expires_at: u64::MAX,
        })
        .await
        .expect("grant pull and retirement access");
    assert!(
        wait_until(
            Duration::from_secs(12),
            Duration::from_millis(25),
            || async {
                let root = catalog_root(&first, view).await.ok().flatten();
                root.is_some()
                    && catalog_root(&second, view).await.ok().flatten() == root
                    && catalog_root(&spare, view).await.ok().flatten() == root
            }
        )
        .await,
        "all members must know the initial placement before the owner stops"
    );

    let digest_path = format!("/v2/{REPOSITORY}/manifests/{digest}");
    let retire = axum::extract::Request::delete(digest_path.as_str())
        .body(axum::body::Body::empty())
        .expect("build a retirement request");
    let backup = if initial.owner == first.id {
        &second
    } else {
        &first
    };
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                backup
                    .registries
                    .peers
                    .peer_readiness(backup.id)
                    .is_some_and(|readiness| readiness.is_ready())
            },
        )
        .await,
        "the backup image holder must finish syncing before accepting a submission"
    );
    let submission = backup
        .hold_workload_submission_for_test()
        .expect("start a submission on a ready image holder");

    let retirement = spare.registry_request_for_test(grant, retire);
    tokio::pin!(retirement);
    let marked = wait_until(
        Duration::from_secs(10),
        Duration::from_millis(25),
        || async {
            admission_check(backup, grant, &digest_path).await.status()
                == http::StatusCode::CONFLICT
        },
    );
    tokio::select! {
        result = &mut retirement => {
            panic!("retirement replied before the submission finished: {result:?}");
        }
        closed = marked => {
            assert!(closed, "the backup image holder must refuse new uses while it waits");
        }
    }
    assert!(
        futures::poll!(&mut retirement).is_pending(),
        "recording retirement must leave the request waiting for the submission"
    );

    let saved_pull = backup
        .read_registry_for_test(grant, &digest_path)
        .await
        .expect("pull by a digest saved before retirement");
    assert_eq!(
        saved_pull.status(),
        http::StatusCode::OK,
        "an accepted workload can still download the image while retirement waits"
    );
    drop(submission);

    let response = tokio::time::timeout(Duration::from_secs(10), &mut retirement)
        .await
        .expect("retirement finishes when the submission is done")
        .expect("retire the release");
    assert_eq!(
        response.status(),
        http::StatusCode::ACCEPTED,
        "retirement is acknowledged after each image holder records it"
    );

    let tag_path = format!("/v2/{REPOSITORY}/manifests/v1");
    for node in [&first, &second] {
        for path in [&digest_path, &tag_path] {
            let response = admission_check(node, grant, path).await;
            assert_eq!(
                response.status(),
                http::StatusCode::CONFLICT,
                "a new workload cannot use the retiring image through {path}"
            );
        }
    }
    let other_digest = format!("/v2/{OTHER_REPOSITORY}/manifests/{digest}");
    let response = admission_check(&first, grant, &other_digest).await;
    assert_eq!(
        response.status(),
        http::StatusCode::OK,
        "a separate repository can still accept workloads using the same bytes"
    );

    let retire_other = axum::extract::Request::delete(other_digest.as_str())
        .body(axum::body::Body::empty())
        .expect("build a retirement request for the other repository");
    let response = spare
        .registry_request_for_test(grant, retire_other)
        .await
        .expect("retire the other repository's digest");
    assert_eq!(response.status(), http::StatusCode::ACCEPTED);

    let rollback = format!("{REPOSITORY}@{digest}");
    let shared_image = format!("{OTHER_REPOSITORY}@{digest}");
    let images = [rollback.clone(), shared_image.clone()];
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                check_retirement(&first, &images)
                    .await
                    .is_ok_and(|found| found.is_empty())
            }
        )
        .await,
        "all members learn about both retirements before a rollback reference is saved"
    );

    save_service_rollback(&spare, format!("127.0.0.1:6581/{rollback}")).await;
    let in_use = check_retirement(&first, &images)
        .await
        .expect("check the rollback references across every member");
    assert_eq!(
        in_use,
        std::slice::from_ref(&rollback),
        "the check finds the rollback on a node without the image and reports the repository it uses"
    );

    let error = reclaim_retired(&first, &images)
        .await
        .expect_err("the rollback must prevent deletion of the batch");
    assert!(
        error.to_string().contains(&rollback),
        "the error names the image still in use"
    );

    let parent = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE,
        "manifests": [{
            "mediaType": MEDIA_TYPE,
            "digest": digest.to_string(),
            "size": manifest.len(),
        }],
    }))
    .expect("encode a parent that needs the retired digest");
    let parent_digest = first_store
        .put_manifest(
            OTHER_REPOSITORY,
            ManifestReference::Tag("parent"),
            MEDIA_TYPE,
            &parent,
        )
        .expect("save the parent only on the first image holder");

    let error = reclaim_retired(&spare, std::slice::from_ref(&shared_image))
        .await
        .expect_err("a parent on any image holder must delay deletion");
    assert!(
        error
            .to_string()
            .contains("another manifest still refers to this digest"),
        "report the manifest reference: {error}"
    );
    first_store
        .reclaim_deleted_digest(OTHER_REPOSITORY, parent_digest)
        .expect("remove the test parent");

    spare_store
        .put_manifest(
            OTHER_REPOSITORY,
            ManifestReference::Tag("v1"),
            MEDIA_TYPE,
            &manifest,
        )
        .expect("leave an old copy on a node outside this placement");
    reclaim_retired(&spare, &[shared_image])
        .await
        .expect("record deletion on both image holders");

    for node in [&first, &second] {
        let deleted = node
            .read_registry_for_test(grant, &other_digest)
            .await
            .expect("read the deleted digest");
        assert_eq!(
            deleted.status(),
            http::StatusCode::NOT_FOUND,
            "each image holder must hide the deleted digest immediately"
        );
    }
    assert!(
        wait_until(
            Duration::from_secs(8),
            Duration::from_millis(25),
            || async {
                [&first_store, &second_store, &spare_store]
                    .iter()
                    .all(|store| {
                        store
                            .blob_size(OTHER_REPOSITORY, digest)
                            .is_ok_and(|size| size.is_none())
                    })
            }
        )
        .await,
        "each local copy must lose its deleted repository link"
    );
    for store in [&first_store, &second_store] {
        assert!(
            store
                .verify_blob(REPOSITORY, digest)
                .expect("check shared bytes"),
            "the repository used by the rollback must keep its copy"
        );
    }

    let (mut owner, survivor) = if initial.owner == first.id {
        (first, second)
    } else {
        (second, first)
    };
    owner.stop_runtime_background_tasks_for_test().await;
    owner.stop().await.expect("stop the owner");
    assert!(
        check_retirement(&survivor, &images).await.is_err(),
        "a missing member must make the check incomplete"
    );
    assert!(
        reclaim_retired(&survivor, &images).await.is_err(),
        "a missing member must prevent deletion"
    );
    let health = survivor.registries.peers.health_monitor();
    health.handle_down_event(owner.id, u64::MAX);

    let catalog = survivor.controllers.topology.registry_catalog();
    assert!(
        wait_until(
            Duration::from_secs(12),
            Duration::from_millis(25),
            || async {
                let Ok(placements) = catalog.placements(view, REPOSITORY) else {
                    return false;
                };
                let Some(placement) = placements.first() else {
                    return false;
                };

                placement.owner == survivor.id && placement.holders.contains(&spare.id)
            }
        )
        .await,
        "the surviving holder should activate the spare and become the owner"
    );

    let expected = [survivor.id, spare.id].into();
    let placements = catalog
        .placements(view, REPOSITORY)
        .expect("read the new placement");
    assert_eq!(placements.len(), 1, "only the new placement is active");
    let placement = placements.first().expect("the active placement");
    assert_eq!(
        placement.holders, expected,
        "the spare replaces the failed owner"
    );
    assert_eq!(placement.required_replicas, initial.required_replicas);
    assert!(
        spare_store
            .verify_blob(REPOSITORY, digest)
            .expect("verify the replacement"),
        "the spare must store the exact release bytes before activation"
    );
    assert!(
        first_store
            .verify_blob(REPOSITORY, digest)
            .expect("verify the first copy"),
        "replacing a holder never removes its files"
    );
    assert!(
        second_store
            .verify_blob(REPOSITORY, digest)
            .expect("verify the second copy"),
        "replacing a holder never removes its files"
    );

    let retry = spare
        .read_registry_for_test(grant, &digest_path)
        .await
        .expect("download the digest from the replacement");
    assert_eq!(
        retry.status(),
        http::StatusCode::OK,
        "existing workloads can retry"
    );
    let body = axum::body::to_bytes(retry.into_body(), manifest.len())
        .await
        .expect("read the retained manifest");
    assert_eq!(
        body.as_ref(),
        manifest,
        "the saved digest still points to the original bytes"
    );
    let response = admission_check(&spare, grant, &digest_path).await;
    assert_eq!(
        response.status(),
        http::StatusCode::CONFLICT,
        "replacement preserves the retirement decision"
    );
});

/// Makes the same manifest request that a new workload uses to check retirement.
async fn admission_check(
    node: &HeadlessNode,
    grant: uuid::Uuid,
    path: &str,
) -> axum::response::Response {
    let request = axum::extract::Request::get(path)
        .header(mantissa_registry::IMAGE_ADMISSION_HEADER, "1")
        .body(axum::body::Body::empty())
        .expect("build an admission request");
    node.registry_request_for_test(grant, request)
        .await
        .expect("check image admission")
}

// Sends one cold burst through real registry peers and counts the full reads at the holders.
local_test!(registry_cold_reads_share_at_most_eight_holder_transfers, {
    const READERS: usize = 10;
    const LAYER: &[u8] = b"one verified layer read by several nodes";
    const OTHER_REPOSITORY: &str = "examples/unlinked";

    let directory = tempfile::tempdir().expect("cluster registry directory");
    let digest = Digest::of(LAYER);
    let mut nodes = Vec::new();
    for index in 0..READERS + 2 {
        let path = directory.path().join(format!("registry-{index}"));
        let store = ContentStore::open(path, Limits::default()).expect("open registry storage");
        if index < 2 {
            let upload = store.begin_upload(REPOSITORY).expect("stage the layer");
            let size = LAYER.len() as u64;
            store
                .append_upload(REPOSITORY, upload, 0, size, LAYER)
                .await
                .expect("write the layer bytes");
            store
                .finish_upload(REPOSITORY, upload, size, digest)
                .expect("publish the verified layer");
        }

        nodes.push(
            HeadlessNode::new_tcp_with_registry(store)
                .await
                .expect("start registry node"),
        );
    }

    let anchor = &nodes[0];
    let token = anchor
        .current_join_token()
        .await
        .expect("cluster join token");
    for node in &nodes[1..] {
        node.join_anchor_addr(&anchor.client_addr(), &token)
            .await
            .expect("join registry node");
    }
    let view = anchor.controllers.topology.active_cluster_view();
    let catalog = anchor.controllers.topology.registry_catalog();
    let candidates: Vec<_> = nodes[..2]
        .iter()
        .map(|node| StorageCandidate {
            node: node.id,
            available_bytes: 1024,
            failure_domain: None,
        })
        .collect();
    for repository in [REPOSITORY, OTHER_REPOSITORY] {
        catalog
            .plan_placement(view, repository, 1, &candidates)
            .await
            .expect("record the holders");
    }
    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned(), OTHER_REPOSITORY.to_owned()].into(),
            actions: [Action::Pull].into(),
            expires_at: u64::MAX,
        })
        .await
        .expect("allow pulls from both repositories");

    assert!(
        wait_until(
            Duration::from_secs(20),
            Duration::from_millis(25),
            || async {
                let root = catalog_root(anchor, view).await.ok().flatten();
                for node in &nodes {
                    let Ok(peers) = node.registries.peers.peer_values_snapshot() else {
                        return false;
                    };
                    if peers
                        .iter()
                        .filter(|(_, peer)| peer.readiness.is_ready())
                        .count()
                        != nodes.len()
                    {
                        return false;
                    }
                    if root.is_none() || catalog_root(node, view).await.ok().flatten() != root {
                        return false;
                    }
                }

                true
            }
        )
        .await,
        "cache peers must agree on membership and the repository catalog before the burst"
    );

    let path = format!("/v2/{REPOSITORY}/blobs/{digest}");
    let mut pulls = Vec::new();
    for node in &nodes[2..] {
        for _ in 0..3 {
            pulls.push(node.read_registry_for_test(grant, &path));
        }
    }
    for response in futures::future::join_all(pulls).await {
        let response = response.expect("send the read");
        assert_eq!(
            response.status(),
            http::StatusCode::OK,
            "each cold pull succeeds"
        );
        let bytes = axum::body::to_bytes(response.into_body(), LAYER.len())
            .await
            .expect("read the verified layer");
        assert_eq!(
            bytes.as_ref(),
            LAYER,
            "every reader gets the original bytes"
        );
    }

    let full_reads: usize = nodes[..2]
        .iter()
        .map(|node| node.registry_holder_blob_reads_for_test())
        .sum();
    assert!(
        (1..=8).contains(&full_reads),
        "the cold burst fetched the layer from holders {full_reads} times"
    );
    let unrelated = format!("/v2/{OTHER_REPOSITORY}/blobs/{digest}");
    let response = nodes[2]
        .read_registry_for_test(grant, &unrelated)
        .await
        .expect("send an authorized read for an unlinked digest");
    assert_eq!(
        response.status(),
        http::StatusCode::NOT_FOUND,
        "a warm file does not grant membership in another repository"
    );
});

// Removing a tag hides it from pulls and listings while the published digest stays available.
local_test!(registry_unlinks_a_tag_without_retiring_its_digest, {
    const MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";

    let directory = tempfile::tempdir().expect("registry directory");
    let first_store = ContentStore::open(directory.path().join("first"), Limits::default())
        .expect("first content store");
    let second_store = ContentStore::open(directory.path().join("second"), Limits::default())
        .expect("second content store");
    let first = HeadlessNode::new_tcp_with_registry(first_store.clone())
        .await
        .expect("first registry node");
    let second = HeadlessNode::new_tcp_with_registry(second_store.clone())
        .await
        .expect("second registry node");
    let token = first
        .current_join_token()
        .await
        .expect("cluster join token");
    second
        .join_anchor_addr(&first.client_addr(), &token)
        .await
        .expect("join the cluster");

    let view = first.controllers.topology.active_cluster_view();
    let catalog = first.controllers.topology.registry_catalog();
    let candidates = [first.id, second.id].map(|node| StorageCandidate {
        node,
        available_bytes: 1024,
        failure_domain: None,
    });
    let placement = catalog
        .plan_placement(view, REPOSITORY, 1, &candidates)
        .await
        .expect("record both image holders");
    let manifest = serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": MEDIA_TYPE,
        "manifests": [],
    }))
    .expect("encode an OCI index");
    let digest = Digest::of(&manifest);
    for tag in ["a-old", "b-current", "c-next"] {
        for store in [&first_store, &second_store] {
            store
                .put_manifest(
                    REPOSITORY,
                    ManifestReference::Tag(tag),
                    MEDIA_TYPE,
                    &manifest,
                )
                .expect("write the manifest to both image holders");
        }
        catalog
            .record_publication(view, REPOSITORY, Some(tag), digest)
            .await
            .expect("publish the tag");
    }

    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned()].into(),
            actions: [Action::Pull, Action::Delete].into(),
            expires_at: u64::MAX,
        })
        .await
        .expect("create the registry grant");
    assert!(
        wait_until(
            Duration::from_secs(10),
            Duration::from_millis(25),
            || async {
                let root = catalog_root(&first, view).await.ok().flatten();
                root.is_some() && catalog_root(&second, view).await.ok().flatten() == root
            }
        )
        .await,
        "both image holders know the published tags and the grant"
    );

    let client = if placement.owner == first.id {
        &second
    } else {
        &first
    };
    let tag_path = format!("/v2/{REPOSITORY}/manifests/a-old");
    let request = axum::extract::Request::delete(tag_path.as_str())
        .body(axum::body::Body::empty())
        .expect("build tag deletion");
    let result = client
        .registry_request_for_test(grant, request)
        .await
        .expect("unlink a tag");
    assert_eq!(
        result.status(),
        http::StatusCode::ACCEPTED,
        "the deletion reaches both image holders"
    );

    let digest_path = format!("/v2/{REPOSITORY}/manifests/{digest}");
    let listing = format!("/v2/{REPOSITORY}/tags/list?n=1");
    for node in [&first, &second] {
        let tag = node
            .read_registry_for_test(grant, &tag_path)
            .await
            .expect("read the removed tag");
        assert_eq!(tag.status(), http::StatusCode::NOT_FOUND);

        let retained = node
            .read_registry_for_test(grant, &digest_path)
            .await
            .expect("read the original digest");
        assert_eq!(retained.status(), http::StatusCode::OK);
        let body = axum::body::to_bytes(retained.into_body(), manifest.len())
            .await
            .expect("retrieve the retained manifest");
        assert_eq!(
            body.as_ref(),
            manifest,
            "a retry by digest still gets the original bytes"
        );

        let tags = node
            .read_registry_for_test(grant, &listing)
            .await
            .expect("list visible tags");
        assert_eq!(tags.status(), http::StatusCode::OK);
        assert!(
            tags.headers()[http::header::LINK]
                .to_str()
                .expect("page link")
                .contains("last=b-current")
        );
        let body = axum::body::to_bytes(tags.into_body(), 1024)
            .await
            .expect("read the tag page");
        let page: serde_json::Value = serde_json::from_slice(&body).expect("decode the tag page");
        assert_eq!(
            page["tags"],
            serde_json::json!(["b-current"]),
            "the removed tag must not consume a slot on the page"
        );
    }

    assert!(
        matches!(
            catalog
                .record_publication(view, REPOSITORY, Some("a-old"), digest)
                .await,
            Err(CatalogError::ImmutableTag)
        ),
        "a delayed retry must not restore the removed tag"
    );
});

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
        let expected = catalog_root(&first.node, view)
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
                || async { catalog_root(&joiner.node, view).await.ok() == Some(expected.clone()) }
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
