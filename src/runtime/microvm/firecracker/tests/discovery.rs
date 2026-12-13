use tokio::task::LocalSet;

use super::*;
use crate::server::headless::{HeadlessConfig, HeadlessNode};

/// Both nodes have Docker and KVM, but only one has all the tools to prepare VM disks.
/// After joining, each node must see exactly what the other can run.
#[tokio::test]
async fn firecracker_discovery_publishes_only_usable_runtimes() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let directory = tempfile::tempdir_in("/var/tmp")?;
    let root = directory.path();
    let docker_root = root.join("docker-only");

    LocalSet::new()
        .run_until(async {
            let worker = discovery_node(root, ImagesConfig::default()).await?;
            let docker_only = discovery_node(
                &docker_root,
                ImagesConfig {
                    umoci: docker_root.join("missing-umoci"),
                    ..Default::default()
                },
            )
            .await?;

            let token = worker.current_join_token().await?;
            docker_only
                .join_anchor_addr(&worker.client_addr(), &token)
                .await?;

            let worker_support = docker_only
                .registries
                .peers
                .peer_runtime_support(worker.id)
                .context("worker runtime support on the joining node")?;
            let docker_support = worker
                .registries
                .peers
                .peer_runtime_support(docker_only.id)
                .context("joining node runtime support on the worker")?;

            docker_only.shutdown().await?;
            worker.shutdown().await?;

            let vm = worker_support
                .contracts
                .iter()
                .find(|contract| contract.backend_kind == "firecracker")
                .context("Firecracker missing from worker advertisement")?;
            assert_eq!(vm.overhead, MicrovmRuntimeConfig::default().overhead);
            assert!(
                worker_support
                    .contracts
                    .iter()
                    .any(|contract| contract.backend_kind == "docker")
            );
            assert!(!docker_support.contracts.is_empty());
            assert!(
                docker_support
                    .contracts
                    .iter()
                    .all(|contract| contract.backend_kind == "docker")
            );
            assert!(!docker_root.join("runtime").exists());
            assert!(!docker_root.join("cache").exists());

            Ok(())
        })
        .await
}

/// Give each daemon private storage while leaving both runtime switches at their defaults.
async fn discovery_node(root: &std::path::Path, tools: ImagesConfig) -> Result<Box<HeadlessNode>> {
    std::fs::create_dir_all(root)?;
    let database = Database::create(root.join("images.redb"))?;
    let worker = MicrovmRuntimeConfig {
        state_root: root.join("runtime"),
        cache_root: root.join("cache"),
        ..Default::default()
    };
    let images = ImageService::new(tools, worker, Some(Arc::new(database)));
    let node = HeadlessNode::new_with_config(HeadlessConfig {
        images: Some(Arc::new(images)),
        ..Default::default()
    })
    .await?;

    Ok(node)
}
