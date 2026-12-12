mod common;

use std::time::Duration;

use common::convergence::wait_until;
use mantissa::cluster::ClusterViewId;
use mantissa::node::id::set_node_id;
use mantissa::server::headless::HeadlessNode;
use mantissa::store::replicated::registry_catalog::{CatalogError, StorageCandidate};
use mantissa_protocol::topology::ClusterOperationStage;
use mantissa_registry::{Action, ContentStore, Digest, GrantSpec, Limits, ManifestReference};
use uuid::Uuid;

const REPOSITORY: &str = "apps/demo";
const DELETED_REPOSITORY: &str = "apps/deleted";
const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
const WAIT: Duration = Duration::from_secs(25);
const OPERATION_WAIT: Duration = Duration::from_secs(90);
const POLL: Duration = Duration::from_millis(40);

struct RegistryNode {
    node: Box<HeadlessNode>,
    store: ContentStore,
    _directory: tempfile::TempDir,
}

impl RegistryNode {
    /// Starts a node with an empty content directory so tests can observe exactly which copies move.
    async fn start(original_peer: Option<Uuid>) -> Self {
        let directory = tempfile::tempdir().expect("registry directory");
        let store = ContentStore::open(directory.path(), Limits::default()).expect("open registry");
        let node = if let Some(peer) = original_peer {
            HeadlessNode::new_tcp_with_restored_registry(store.clone(), peer).await
        } else {
            HeadlessNode::new_tcp_with_registry(store.clone()).await
        }
        .expect("start registry node");

        Self {
            node,
            store,
            _directory: directory,
        }
    }

    /// Joins the source view through its TCP listener so the nodes can exchange catalogs.
    async fn join(&self, anchor: &Self) {
        let token = anchor.node.current_join_token().await.expect("join token");
        self.node
            .join_anchor_addr(&anchor.node.client_addr(), &token)
            .await
            .expect("join registry cluster");
    }

    /// Reads the view used by registry authorization after each topology operation.
    fn view(&self) -> ClusterViewId {
        self.node.controllers.topology.active_cluster_view()
    }
}

/// Encodes a small OCI index that still goes through the real manifest copy path.
fn manifest() -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "schemaVersion": 2,
        "mediaType": INDEX_MEDIA_TYPE,
        "manifests": [],
    }))
    .expect("encode test image")
}

/// Pins the initial image holders so the test can put both copies on one side of a split.
async fn publish(
    anchor: &RegistryNode,
    repository: &str,
    members: &[&RegistryNode],
    copies: &[&RegistryNode],
) -> Digest {
    let view = anchor.view();
    let catalog = anchor.node.controllers.topology.registry_catalog();
    let candidates = members
        .iter()
        .map(|member| StorageCandidate {
            node: member.node.id,
            available_bytes: 1024,
            failure_domain: None,
        })
        .collect::<Vec<_>>();
    catalog
        .plan_placement(view, repository, 1, &candidates)
        .await
        .expect("choose initial image holders");
    let manifest = manifest();
    let digest = Digest::of(&manifest);
    for holder in copies {
        holder
            .store
            .put_manifest(
                repository,
                ManifestReference::Tag("v1"),
                INDEX_MEDIA_TYPE,
                &manifest,
            )
            .expect("save a verified source copy");
    }
    catalog
        .record_publication(view, repository, Some("v1"), digest)
        .await
        .expect("publish test image");

    digest
}

/// Creates a grant in the current view so tests exercise the same registry authorization as clients.
async fn grant(node: &RegistryNode, repository: &str) -> Uuid {
    let (id, _) = node
        .node
        .controllers
        .topology
        .registry_catalog()
        .create_grant(GrantSpec {
            repositories: [repository.to_owned()].into(),
            actions: [Action::Pull, Action::Delete].into(),
            expires_at: u64::MAX,
        })
        .await
        .expect("create a scoped grant");

    id
}

/// Waits for every member to learn the publication before checking registry behavior.
async fn wait_catalog(nodes: &[RegistryNode], repository: &str, digest: Digest) {
    assert!(
        wait_until(WAIT, POLL, || async {
            nodes.iter().all(|member| {
                member
                    .node
                    .controllers
                    .topology
                    .registry_catalog()
                    .is_published(member.view(), repository, digest)
                    .unwrap_or(false)
            })
        })
        .await,
        "every member learns the current publication"
    );
}

/// Waits for the saved source count that split validation checks after metadata sync.
/// Peer readiness can become visible before that count reaches every member.
async fn wait_for_split_source_count(nodes: &[RegistryNode], view: ClusterViewId) {
    let expected =
        u32::try_from(nodes.len()).expect("source member count fits in cluster metadata");
    assert!(
        wait_until(WAIT, POLL, || async {
            nodes.iter().all(|member| {
                let count = member
                    .node
                    .stores
                    .cluster_view
                    .winning_cluster_node_count_for(view.cluster_id)
                    .expect("read the saved source count");

                count.is_some_and(|count| count.source_view == view && count.node_count == expected)
            })
        })
        .await,
        "all source members save the same count of {expected} nodes for view {view}"
    );
}

/// Calls OCI deletion with an explicit path so tag unlink and digest retirement stay distinct.
async fn delete(node: &RegistryNode, grant: Uuid, path: &str) -> http::StatusCode {
    let request = axum::extract::Request::delete(path)
        .body(axum::body::Body::empty())
        .expect("build registry deletion");

    node.node
        .registry_request_for_test(grant, request)
        .await
        .expect("receive registry deletion response")
        .status()
}

/// Submits the real split RPC and returns the children and preview text reported by topology.
async fn split(
    node: &RegistryNode,
    children: [&[RegistryNode]; 2],
    dry_run: bool,
) -> (Uuid, [ClusterViewId; 2], String) {
    let id = Uuid::new_v4();
    let mut request = node.node.clients.cluster.topology.split_cluster_request();
    let mut input = request.get().init_req();
    input.set_operation_id(id.as_bytes());
    input.set_dry_run(dry_run);
    node.view().write_capnp(input.reborrow().init_source_view());
    let mut targets = input.init_targets(2);
    for (index, members) in children.into_iter().enumerate() {
        let mut target = targets.reborrow().get(index as u32);
        target.set_name(format!("registry-child-{index}"));
        let mut nodes = target
            .init_selector()
            .init_explicit_nodes(members.len() as u32);
        for (index, member) in members.iter().enumerate() {
            set_node_id(nodes.reborrow().get(index as u32), &member.node.id);
        }
    }
    let response = request.send().promise.await.expect("submit registry split");
    let operation = response
        .get()
        .expect("read split response")
        .get_op()
        .expect("read split operation");
    let targets = operation.get_target_views().expect("read split targets");
    let details = operation
        .get_details()
        .expect("read split details")
        .to_string()
        .expect("decode split details");

    (
        id,
        [0, 1].map(|index| ClusterViewId::from_capnp(targets.get(index)).expect("child view")),
        details,
    )
}

/// Submits a merge across the real topology capabilities of two separated views.
async fn merge(node: &RegistryNode, destination: ClusterViewId) -> Uuid {
    let id = Uuid::new_v4();
    let mut request = node.node.clients.cluster.topology.merge_clusters_request();
    let mut input = request.get().init_req();
    input.set_operation_id(id.as_bytes());
    node.view().write_capnp(input.reborrow().init_source_view());
    destination.write_capnp(input.init_destination_view());
    request.send().promise.await.expect("submit registry merge");

    id
}

/// Returns the durable terminal stage and registry diagnostics through the operator's API.
async fn outcome(node: &RegistryNode, id: Uuid) -> (ClusterOperationStage, String) {
    let mut last = None;
    let result = tokio::time::timeout(OPERATION_WAIT, async {
        loop {
            let mut request = node
                .node
                .clients
                .cluster
                .topology
                .get_cluster_operation_request();
            request.get().set_id(id.as_bytes());
            let reply = request
                .send()
                .promise
                .await
                .expect("read cluster operation");
            let operation = reply
                .get()
                .expect("read operation response")
                .get_op()
                .expect("read saved operation");
            let stage = operation.get_stage().expect("read operation stage");
            let details = operation
                .get_details()
                .expect("read operation details")
                .to_string()
                .expect("decode operation details");
            if matches!(
                stage,
                ClusterOperationStage::Finalized | ClusterOperationStage::Aborted
            ) {
                return (stage, details);
            }
            last = Some((stage, details));
            tokio::time::sleep(POLL).await;
        }
    })
    .await;

    result.unwrap_or_else(|_| {
        panic!("registry operation {id} did not finish, last observed {last:?}")
    })
}

local_test!(registry_split_stages_replicas_and_keeps_deletion_history, {
    let mut nodes = Vec::new();
    for _ in 0..4 {
        nodes.push(RegistryNode::start(None).await);
    }
    for node in &nodes[1..] {
        node.join(&nodes[0]).await;
    }
    assert!(
        wait_until(WAIT, POLL, || async {
            nodes.iter().all(|node| {
                nodes.iter().all(|peer| {
                    node.node
                        .registries
                        .peers
                        .peer_readiness(peer.node.id)
                        .is_some_and(|readiness| readiness.is_ready())
                })
            })
        })
        .await,
        "all source members are ready"
    );

    // Publish two images on the same two holders. Keep one and reclaim the other before splitting.
    let original = nodes[0].view();
    let holders = [&nodes[0], &nodes[1]];
    let digest = publish(&nodes[0], REPOSITORY, &holders, &holders).await;
    let deleted = publish(&nodes[0], DELETED_REPOSITORY, &holders, &holders).await;
    wait_catalog(&nodes, DELETED_REPOSITORY, deleted).await;
    let deletion_grant = grant(&nodes[0], DELETED_REPOSITORY).await;
    let deleted_path = format!("/v2/{DELETED_REPOSITORY}/manifests/{deleted}");
    assert!(
        wait_until(WAIT, POLL, || async {
            delete(&nodes[0], deletion_grant, &deleted_path).await == http::StatusCode::ACCEPTED
        })
        .await,
        "retire the digest after image holders learn the grant"
    );
    assert!(
        wait_until(WAIT, POLL, || async {
            let mut request = nodes[0]
                .node
                .clients
                .cluster
                .registry_admin
                .reclaim_retired_request();
            request
                .get()
                .init_images(1)
                .set(0, format!("{DELETED_REPOSITORY}@{deleted}"));
            request.send().promise.await.is_ok()
        })
        .await,
        "record deletion before preparing the children"
    );

    // Wait for the saved membership count so the split reaches the registry replica check.
    wait_for_split_source_count(&nodes, original).await;

    // A one-member child cannot keep both registry replicas. The rejection names the repository.
    let (unsafe_id, _, _) = split(&nodes[0], [&nodes[..1], &nodes[1..]], false).await;
    let (stage, detail) = outcome(&nodes[0], unsafe_id).await;
    assert_eq!(stage, ClusterOperationStage::Aborted, "{detail}");
    assert!(
        detail.contains(REPOSITORY),
        "the split rejection must name the affected repository: {detail}"
    );
    assert!(nodes.iter().all(|node| node.view() == original));

    // Both two-member children have room for the replicas and should appear in the dry run.
    let (_, _, preview) = split(&nodes[0], [&nodes[..2], &nodes[2..]], true).await;
    for child in ["registry-child-0", "registry-child-1"] {
        assert!(
            preview
                .lines()
                .any(|line| line.contains(child) && line.contains(REPOSITORY)),
            "{preview}"
        );
    }
    let (id, children, _) = split(&nodes[0], [&nodes[..2], &nodes[2..]], false).await;
    let (stage, detail) = outcome(&nodes[0], id).await;
    assert_eq!(stage, ClusterOperationStage::Finalized, "{detail}");
    assert!(
        wait_until(WAIT, POLL, || async {
            nodes
                .iter()
                .enumerate()
                .all(|(index, node)| node.view() == children[index / 2])
        })
        .await,
        "all members install their child catalog"
    );

    // Each child needs local files, the live tag, and the record of the reclaimed image.
    for node in &nodes {
        let catalog = node.node.controllers.topology.registry_catalog();
        assert!(
            node.store
                .verify_blob(REPOSITORY, digest)
                .expect("verify each child copy")
        );
        assert_eq!(
            catalog
                .resolve_tag(node.view(), REPOSITORY, "v1")
                .expect("resolve tag in child catalog"),
            Some(digest)
        );
        assert!(
            matches!(
                catalog
                    .record_publication(node.view(), DELETED_REPOSITORY, None, deleted)
                    .await,
                Err(CatalogError::Retired)
            ),
            "a deletion survives in both child views"
        );
        assert!(
            catalog.list_grants().expect("list child grants").is_empty(),
            "grants expire at the view boundary"
        );
    }

    // Removing a tag in only one child leaves a conflict the merge must report.
    let version = format!("/v2/{REPOSITORY}/manifests/v1");
    let source_grant = grant(&nodes[0], REPOSITORY).await;
    assert!(
        wait_until(WAIT, POLL, || async {
            delete(&nodes[0], source_grant, &version).await == http::StatusCode::ACCEPTED
        })
        .await,
        "remove the version from only one child"
    );
    let conflicting_merge = merge(&nodes[0], children[1]).await;
    let (stage, detail) = outcome(&nodes[0], conflicting_merge).await;
    assert_eq!(stage, ClusterOperationStage::Aborted, "{detail}");
    assert!(
        detail.contains("apps/demo:v1"),
        "report the exact conflicting tag: {detail}"
    );
    assert_eq!(nodes[0].view(), children[0]);

    // Remove the tag in the other child so the catalogs can merge.
    let target_grant = grant(&nodes[2], REPOSITORY).await;
    assert!(
        wait_until(WAIT, POLL, || async {
            delete(&nodes[2], target_grant, &version).await == http::StatusCode::ACCEPTED
        })
        .await,
        "remove the same version from the other child"
    );
    let id = merge(&nodes[0], children[1]).await;
    let (stage, detail) = outcome(&nodes[0], id).await;
    assert_eq!(stage, ClusterOperationStage::Finalized, "{detail}");
    assert!(
        wait_until(WAIT, POLL, || async {
            nodes.iter().all(|node| node.view() == children[1])
        })
        .await,
        "both child views install the merged catalog"
    );

    // The merged catalog keeps the live digest and both deletions.
    for node in &nodes {
        let catalog = node.node.controllers.topology.registry_catalog();
        assert!(
            catalog
                .is_published(node.view(), REPOSITORY, digest)
                .expect("read publication from merged catalog")
        );
        assert_eq!(
            catalog
                .resolve_tag(node.view(), REPOSITORY, "v1")
                .expect("resolve tag in merged catalog"),
            None
        );
        assert!(matches!(
            catalog
                .record_publication(node.view(), DELETED_REPOSITORY, None, deleted)
                .await,
            Err(CatalogError::Retired)
        ));
    }
});

local_test!(registry_restore_rebuilds_empty_holder_storage, {
    let source = RegistryNode::start(None).await;
    let restored = RegistryNode::start(Some(source.node.id)).await;
    let digest = publish(&source, REPOSITORY, &[&source, &restored], &[&source]).await;
    let grant = grant(&source, REPOSITORY).await;
    let path = format!("/v2/{REPOSITORY}/manifests/{digest}");
    let unavailable = restored
        .node
        .read_registry_for_test(grant, &path)
        .await
        .expect("query the isolated restored registry");
    assert_eq!(
        unavailable.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "an isolated restore cannot serve a registry"
    );

    restored.join(&source).await;
    assert!(
        wait_until(WAIT, POLL, || async {
            restored
                .node
                .read_registry_for_test(grant, &path)
                .await
                .is_ok_and(|response| response.status() == http::StatusCode::OK)
        })
        .await,
        "the restored registry reopens after current members verify its catalog and copy its files"
    );
    assert!(
        restored
            .store
            .verify_blob(REPOSITORY, digest)
            .expect("verify the restored manifest file"),
        "the restored image holder has its own verified file"
    );
    let (restored_digest, _, _) = restored
        .store
        .manifest_info(REPOSITORY, ManifestReference::Tag("v1"))
        .expect("read the restored manifest index")
        .expect("the restored manifest index contains v1");
    assert_eq!(restored_digest, digest);
});

local_test!(registry_restore_waits_for_a_member_known_to_the_backup, {
    let original_peer = Uuid::new_v4();
    let restored = RegistryNode::start(Some(original_peer)).await;
    let new_peer = RegistryNode::start(None).await;
    let digest = publish(&new_peer, REPOSITORY, &[&new_peer, &restored], &[&new_peer]).await;
    let grant = grant(&new_peer, REPOSITORY).await;
    restored.join(&new_peer).await;
    let nodes = [new_peer, restored];
    wait_catalog(&nodes, REPOSITORY, digest).await;

    let path = format!("/v2/{REPOSITORY}/manifests/{digest}");
    let response = nodes[1]
        .node
        .read_registry_for_test(grant, &path)
        .await
        .expect("query the restored registry after it syncs with the new peer");

    assert_eq!(
        response.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "a peer outside the backup cannot confirm the deletion history"
    );
});

// Reject oversized catalogs before decoding rows or staging a merge on disk.
local_test!(registry_merge_rejects_catalog_above_four_mib, {
    let member = RegistryNode::start(None).await;
    let mut request = member
        .node
        .clients
        .cluster
        .topology
        .stage_registry_merge_request();
    let mut input = request.get();
    input.set_operation(Uuid::new_v4().as_bytes());
    member.view().write_capnp(input.reborrow().init_view());
    input.set_snapshot(&vec![0; 4 * 1024 * 1024 + 1]);

    let error = request
        .send()
        .promise
        .await
        .err()
        .expect("accepted oversized merge catalog");
    assert!(
        error.to_string().contains("exceeds the transfer limit"),
        "unexpected rejection: {error}"
    );

    member
        .node
        .shutdown()
        .await
        .expect("shutdown registry member");
});
