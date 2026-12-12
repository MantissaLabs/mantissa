//! Exercise publication against a remote owner while the agent keeps its local disk.

use super::*;
use crate::images::{SnapshotSource, reference::ManagedReference};
use crate::secrets::types::SecretCiphertext;
use crate::store::replicated::registry_catalog::RepositoryPlacement;
use mantissa_registry::{Descriptor, Digest, ManifestReference};
use tokio::io::AsyncReadExt;

const REPOSITORY: &str = "snapshots/review";
const NAME: &str = "snapshots/review:dev-v1";

pub(super) struct Publication {
    replica: Box<HeadlessNode>,
    _directory: tempfile::TempDir,
    saved: agents::PublishedSnapshot,
    disk: Digest,
}

/// A failed attempt leaves the previous successful turn available for export.
pub(super) async fn publish(
    node: &HeadlessNode,
    client: &ClientConfig,
    store: &ContentStore,
    session: Uuid,
    saved_run: Uuid,
    failed_run: Uuid,
) -> Result<Publication> {
    assert!(store.tags("snapshots/agents", None, 1)?.is_none());

    let mut peer = node.clients.cluster.peer_agents.snapshot_request();
    peer.get().set_session_id(session.as_bytes());
    peer.get().set_saved_run_id(saved_run.as_bytes());
    let denied = peer
        .send()
        .promise
        .await
        .err()
        .context("peer published a snapshot")?;
    assert!(denied.to_string().contains("local admin session"));

    let outside =
        agents::publish_snapshot(client, session, Some(saved_run), Some("app/review:v1")).await;
    assert!(outside.is_err(), "published outside the reserved namespace");

    let failure = agents::publish_snapshot(client, session, Some(failed_run), Some(NAME))
        .await
        .expect_err("published a failed run");
    assert!(
        format!("{failure:#}").contains("only a successful agent run"),
        "expected the agent controller to reject the failed run, got {failure:#}"
    );

    let directory = tempfile::tempdir()?;
    let remote = ContentStore::open(directory.path().join("registry"), Default::default())?;
    let replica = HeadlessNode::new_tcp_with_registry(remote.clone()).await?;
    let token = node.current_join_token().await?;
    replica
        .join_anchor_addr(&node.client_addr(), &token)
        .await?;
    place_on_both_nodes(node, &replica).await?;

    let saved = agents::publish_snapshot(client, session, None, Some(NAME)).await?;
    assert_eq!(saved.copies, 2);
    assert_eq!(saved.saved_run_id, saved_run);

    let run = node
        .controllers
        .agents
        .list_runs(Some(session))?
        .into_iter()
        .find(|run| run.id == saved_run)
        .context("missing saved run")?;
    let owner = ImageOwner {
        workload_id: run.workload_id.context("missing workload for saved run")?,
        task_epoch: run.task_epoch,
        launch_attempt: run.launch_attempt,
    };
    let disk = check_artifact(store, node, session, owner, &saved.reference).await?;
    let copy = check_artifact(&remote, &replica, session, owner, &saved.reference).await?;
    assert_eq!(copy, disk);

    check_registry_access(&replica).await?;

    Ok(Publication {
        replica,
        saved,
        disk,
        _directory: directory,
    })
}

/// A push grant can neither download a private snapshot nor forge a saved run.
async fn check_registry_access(owner: &HeadlessNode) -> Result<()> {
    use axum::body::Body;
    use http::{Request, StatusCode};
    use mantissa_registry::{Action, GrantSpec};

    let catalog = owner.controllers.topology.registry_catalog();
    let (grant, _) = catalog
        .create_grant(GrantSpec {
            repositories: [REPOSITORY.to_owned()].into(),
            actions: [Action::Push].into(),
            expires_at: u64::MAX,
        })
        .await?;

    let path = format!("/v2/{REPOSITORY}/manifests/dev-v1");
    let read = owner.read_registry_for_test(grant, &path).await?;
    assert_eq!(
        read.status(),
        StatusCode::FORBIDDEN,
        "read without pull permission"
    );

    let write = Request::put(path).body(Body::empty())?;
    let push = owner.registry_request_for_test(grant, write).await?;
    assert_eq!(
        push.status(),
        StatusCode::FORBIDDEN,
        "pushed to a reserved repository"
    );

    Ok(())
}

/// Force the agent node to send the bytes to a different owner over the peer transport.
async fn place_on_both_nodes(node: &HeadlessNode, replica: &HeadlessNode) -> Result<()> {
    let topology = &node.controllers.topology;
    let view = topology.active_cluster_view();
    let placement = RepositoryPlacement {
        revision: 0,
        owner: replica.id,
        required_replicas: 2,
        holders: [node.id, replica.id].into(),
    };
    topology
        .registry_catalog()
        .install_placement(view, REPOSITORY, placement.clone())
        .await?;

    let catalog = replica.controllers.topology.registry_catalog();
    tokio::time::timeout(TURN_TIMEOUT, async {
        let mut poll = tokio::time::interval(Duration::from_millis(40));
        while !catalog.placements(view, REPOSITORY)?.contains(&placement) {
            poll.tick().await;
        }

        Ok::<_, anyhow::Error>(())
    })
    .await
    .context("owner did not learn the snapshot placement")?
}

/// Follow the same pinned reference a child will receive and verify every stored byte.
async fn check_artifact(
    store: &ContentStore,
    node: &HeadlessNode,
    session: Uuid,
    owner: ImageOwner,
    reference: &str,
) -> Result<Digest> {
    let image = ManagedReference::parse(reference)?.context("missing cluster reference")?;
    assert_eq!(image.repository, REPOSITORY);
    let mut manifest = store
        .open_manifest(REPOSITORY, ManifestReference::Tag("dev-v1"))?
        .context("missing snapshot tag")?;
    let mut bytes = Vec::new();
    manifest.body.read_to_end(&mut bytes).await?;
    assert_eq!(
        image.manifest,
        ManifestReference::Digest(Digest::of(&bytes))
    );

    let source = SnapshotSource::for_session(session, owner);
    assert!(source.matches(&manifest.metadata));
    assert_eq!(manifest.metadata.annotations.len(), 1);
    assert!(
        manifest
            .metadata
            .annotations
            .contains_key("io.mantissa.snapshot.source")
    );

    let later_attempt = ImageOwner {
        launch_attempt: owner.launch_attempt + 1,
        ..owner
    };
    let other_source = SnapshotSource::for_session(session, later_attempt);
    assert!(
        !other_source.matches(&manifest.metadata),
        "retry matched a different attempt"
    );

    let config = manifest
        .metadata
        .config
        .context("missing snapshot config")?;
    let encrypted = read_blob(store, &config).await?;
    let envelope: SecretCiphertext = serde_json::from_slice(&encrypted)?;
    let topology = &node.controllers.topology;
    let keys = topology
        .registry_catalog()
        .snapshot_key_ids(topology.active_cluster_view())?;
    assert_eq!(keys, [envelope.master_key_id].into());

    let keyring = node.stores.secret_keyring.read().await.clone();
    assert!(
        keyring
            .decrypt(session, owner.workload_id, &envelope)
            .is_err()
    );
    assert!(
        keyring
            .decrypt_payload(other_source.config_context(), &envelope)
            .is_err(),
        "a different launch could decrypt the configuration"
    );

    let plaintext = keyring.decrypt_payload(source.config_context(), &envelope)?;
    let defaults: serde_json::Value = serde_json::from_slice(&plaintext)?;
    let layer = &manifest.metadata.layers[0];
    assert_eq!(
        defaults["owner"],
        json!({
            "workload_id": owner.workload_id,
            "task_epoch": owner.task_epoch,
            "launch_attempt": owner.launch_attempt
        })
    );
    assert_eq!(defaults["layer"], serde_json::to_value(layer)?);
    assert!(defaults["disk_bytes"].as_u64().is_some_and(|size| size > 0));
    read_blob(store, layer).await?;

    Ok(layer.digest.parse()?)
}

/// Check descriptor length and digest independently on each holder.
async fn read_blob(store: &ContentStore, descriptor: &Descriptor) -> Result<Vec<u8>> {
    let digest = descriptor.digest.parse()?;
    let mut blob = store
        .open_blob(REPOSITORY, digest)?
        .context("missing snapshot blob")?;
    let mut bytes = Vec::new();
    blob.read_to_end(&mut bytes).await?;
    assert_eq!(bytes.len() as u64, descriptor.size);
    assert_eq!(Digest::of(&bytes), digest);

    Ok(bytes)
}

impl Publication {
    /// Three independent workers must be able to use the second holder
    /// after the node that published the snapshot goes offline.
    pub(super) async fn restore_on_workers(&self, publisher: &mut HeadlessNode) -> Result<()> {
        // The new workers join through the surviving holder after rotation.
        // None of them has ever seen the key that encrypted the configuration.
        self.replica
            .clients
            .cluster
            .secrets
            .rotate_master_key_request()
            .send()
            .promise
            .await?
            .get()?;

        let before = self.replica.registry_holder_blob_reads_for_test();
        publisher.stop_cluster_background_tasks();
        publisher.stop().await?;

        let ready = tokio::sync::Barrier::new(3);
        let workers = (0..3).map(|_| {
            restore::start_remote_child(&self.replica, &self.saved.reference, self.disk, &ready)
        });
        let results = futures::future::join_all(workers).await;

        publisher.start().await?;
        publisher.ensure_cluster_background_tasks();
        for result in results {
            result?;
        }

        let reads = self.replica.registry_holder_blob_reads_for_test() - before;
        ensure!(reads > 0, "no child downloaded the published snapshot");
        assert_eq!(
            self.replica.worker_reads(self.disk),
            0,
            "holder launched an unassigned child"
        );
        assert_eq!(
            publisher.worker_reads(self.disk),
            0,
            "publisher fetched a child disk"
        );

        // A running listener is insufficient for the two-copy retry. The
        // surviving holder must see the publisher as available again.
        let health = self.replica.registries.peers.health_monitor();
        tokio::time::timeout(TURN_TIMEOUT, async {
            let mut poll = tokio::time::interval(Duration::from_millis(100));
            while health.status(publisher.id) != mantissa_health::Status::Alive {
                poll.tick().await;
            }
        })
        .await
        .context("the returning publisher was not reachable")?;

        Ok(())
    }

    /// A later successful turn needs a new tag and cannot replace an existing setup.
    pub(super) async fn check_replacement(
        &self,
        client: &ClientConfig,
        session: Uuid,
        last: Uuid,
    ) -> Result<()> {
        let conflict = agents::publish_snapshot(client, session, Some(last), Some(NAME)).await;
        assert!(conflict.is_err(), "replaced an immutable snapshot");

        let socket = client.socket.as_deref().context("agent test socket")?;
        let state = socket.parent().context("agent test state directory")?;
        let mut command = cli_command(state)?;
        command.args([
            "agents",
            "snapshot",
            &session.to_string(),
            "--run-id",
            &last.to_string(),
        ]);
        let output = tokio::time::timeout(TURN_TIMEOUT, command.output()).await??;
        let diagnostics = String::from_utf8(output.stderr)?;
        ensure!(
            output.status.success(),
            "CLI snapshot failed with {diagnostics}"
        );
        assert!(diagnostics.contains(&last.to_string()));

        let stdout = String::from_utf8(output.stdout)?;
        let image = ManagedReference::parse(stdout.trim())?
            .context("CLI did not print a cluster reference")?;
        assert_eq!(image.repository, "snapshots/agents");
        assert!(matches!(image.manifest, ManifestReference::Digest(_)));
        assert_ne!(stdout.trim(), self.saved.reference);

        Ok(())
    }

    /// Simulate losing the original reply and retry after all local leases are gone.
    pub(super) async fn retry_after_close(
        self,
        client: &ClientConfig,
        session: Uuid,
    ) -> Result<()> {
        let run = Some(self.saved.saved_run_id);
        let retry = agents::publish_snapshot(client, session, run, Some(NAME)).await?;
        assert_eq!(retry.reference, self.saved.reference);
        assert_eq!(retry.copies, 2);

        let new =
            agents::publish_snapshot(client, session, run, Some("snapshots/review:late")).await;
        assert!(new.is_err(), "exported a closed session to a new name");
        self.replica.shutdown().await?;

        let unavailable = agents::publish_snapshot(client, session, run, Some(NAME)).await;
        assert!(
            unavailable.is_err(),
            "confirmed two copies after losing the owner"
        );

        Ok(())
    }
}
