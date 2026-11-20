use base64::{Engine, engine::general_purpose::STANDARD};
use mantissa_client::{config::ClientConfig, jobs};
use tokio::task::LocalSet;

use super::*;
use crate::images::ImageError;
use crate::images::fixtures::{INDEX, MANIFEST, descriptor, digest};
use crate::runtime::testing::new_in_memory_runtime_backend;
use crate::server::headless::{HeadlessConfig, HeadlessNode};
use crate::workload::types::ExecutionSpec;

/// New submissions need current boot credentials while accepted work can reuse verified files.
#[tokio::test]
async fn firecracker_boot_registry_revocation_blocks_new_submissions() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let fixture = Fixture::new().await?;
    let boot = fixture.boot().await?;
    let (registry, boot_reference) = signed_boot_registry(&boot).await?;

    let login = STANDARD.encode("boot-reader:fixture-password");
    *registry.state.authorization.lock() = Some(format!("Basic {login}"));

    let root = fixture._directory.path();
    let credentials = root.join("boot-auth.json");
    let docker_config = json!({ "auths": { &registry.host: { "auth": login } } });
    std::fs::write(&credentials, serde_json::to_vec(&docker_config)?)?;

    let mut config = fixture.config.clone();
    config.state_root = root.join("private-registry-state");
    config.cache_root = root.join("private-registry-cache");
    config.boot_bundle = Some(boot_reference);
    config.boot_credentials = Some(credentials);

    let mut image_config = fixture.image_config.clone();
    image_config.registries.insert(
        registry.host.clone(),
        RegistryConfig {
            allow_http: true,
            ..Default::default()
        },
    );
    let images = ImageService::new(image_config, config, Some(fixture.database.clone()));
    let mut execution: ExecutionSpec<Uuid> = serde_json::from_value(json!({
        "image": fixture._registry.image(),
        "cpu_millis": 1000,
        "memory_bytes": 64 << 20,
    }))?;

    images
        .resolve_new(&mut execution, ExecutionPlatform::MicroVm, None)
        .await?;
    let accepted = execution
        .resolved_execution
        .take()
        .context("accepted image metadata")?;
    let reference = accepted
        .boot_bundle_reference
        .as_deref()
        .context("accepted boot reference")?;
    let platform = accepted.platform(std::env::consts::ARCH)?;
    let manifest = platform
        .boot_manifest_digest
        .as_deref()
        .context("accepted boot manifest")?;
    let prepared = images.prepare_boot(reference, manifest).await?;

    let rotated_login = STANDARD.encode("boot-reader:rotated-password");
    *registry.state.authorization.lock() = Some(format!("Basic {rotated_login}"));

    let denied = images
        .resolve_new(&mut execution, ExecutionPlatform::MicroVm, None)
        .await;

    assert!(
        matches!(denied, Err(ImageError::Authorization(_))),
        "{denied:?}"
    );
    assert!(execution.resolved_execution.is_none());

    let requests = registry.state.requests.load(Ordering::Relaxed);
    let retry = images.prepare_boot(reference, manifest).await?;

    assert!(
        Arc::ptr_eq(&prepared.files, &retry.files),
        "retry did not reuse the verified boot files"
    );
    assert_eq!(registry.state.requests.load(Ordering::Relaxed), requests);

    Ok(())
}

/// Keeps an approved repository through a cold launch and cold daemon recovery.
#[tokio::test]
async fn firecracker_boot_repository_survives_default_change() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let boot = fixture.boot().await?;
    let (original, approved) = signed_boot_registry(&boot).await?;
    let (replacement, default) = signed_boot_registry(&boot).await?;

    let original_login = STANDARD.encode("original:pull");
    let replacement_login = STANDARD.encode("replacement:pull");
    *original.state.authorization.lock() = Some(format!("Basic {original_login}"));
    *replacement.state.authorization.lock() = Some(format!("Basic {replacement_login}"));

    let root = fixture._directory.path();
    let credentials = root.join("boot-auth.json");
    let docker_config = json!({
        "auths": {
            &original.host: { "auth": original_login },
            &replacement.host: { "auth": replacement_login },
        },
    });
    std::fs::write(&credentials, serde_json::to_vec(&docker_config)?)?;
    fixture.config.boot_credentials = Some(credentials);

    for registry in [&original, &replacement] {
        fixture.image_config.registries.insert(
            registry.host.clone(),
            RegistryConfig {
                allow_http: true,
                ..Default::default()
            },
        );
    }

    let mut submit_config = fixture.config.clone();
    submit_config.enabled = false;
    submit_config.boot_bundle = Some(approved.clone());
    let images = Arc::new(ImageService::new(
        fixture.image_config.clone(),
        submit_config,
        None,
    ));
    fixture.accepted = submit_on_oci_node(&fixture, images).await?;
    ensure!(
        fixture.accepted.boot_bundle_reference.as_deref() == Some(approved.as_str()),
        "submission lost the approved repository"
    );

    fixture.config.boot_bundle = Some(default.clone());
    fixture.config.cache_root = root.join("cold-cache");
    fixture.reopen_images();

    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("worker backend")?;
            let manifest = fixture
                .accepted
                .platform(std::env::consts::ARCH)?
                .boot_manifest_digest
                .clone()
                .context("accepted boot manifest")?;

            let allowed = original
                .state
                .authorization
                .lock()
                .replace("revoked".into());
            let denied = fixture.images.prepare_boot(&approved, &manifest).await;
            *original.state.authorization.lock() = allowed;

            ensure!(
                matches!(denied, Err(ImageError::Authorization(_))),
                "cold pull must fail when the approved repository rejects its credentials"
            );
            let original_requests = original.state.requests.load(Ordering::Relaxed);
            ensure!(
                replacement.state.requests.load(Ordering::Relaxed) == 0,
                "failed cold pull tried the default repository"
            );

            let mut request = fixture.request("approved-repository").await?;
            let handle = backend.create_instance(request.clone()).await?;
            backend.prepare_instance(&handle).await?;
            backend.configure_instance_networks(&handle, &[]).await?;
            backend.start_instance(&handle).await?;

            ensure!(
                original.state.requests.load(Ordering::Relaxed) > original_requests
                    && replacement.state.requests.load(Ordering::Relaxed) == 0,
                "cold worker pulled from the wrong repository"
            );
            let record = fixture
                .store
                .get(Uuid::parse_str(&handle)?)?
                .context("saved VM")?;
            let state = State::decode(&record.backend_state)?;
            ensure!(
                state.boot_reference == approved,
                "local record lost the approved repository"
            );

            // The existing jail mounts keep their files while recovery refills the empty cache.
            std::fs::remove_dir_all(fixture.config.cache_root.join("boot"))?;
            let original_requests = original.state.requests.load(Ordering::Relaxed);
            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("reopened worker backend")?;
            let restored = fixture
                .store
                .get(record.launch_id)?
                .context("restored VM")?;
            let info = backend.inspect_instance(&handle).await?;

            ensure!(
                restored.process == record.process && info.state.running == Some(true),
                "daemon recovery did not adopt the existing VMM"
            );
            ensure!(
                original.state.requests.load(Ordering::Relaxed) > original_requests
                    && replacement.state.requests.load(Ordering::Relaxed) == 0,
                "daemon recovery pulled from the wrong repository"
            );

            let original_state = original.state.clone();
            let original_requests = original_state.requests.load(Ordering::Relaxed);
            drop(original);

            let warm = fixture.images.prepare_boot(&approved, &manifest).await?;
            let new_revision = submit_on_oci_node(fixture, fixture.images.clone()).await?;
            ensure!(
                new_revision.boot_bundle_reference.as_deref() == Some(default.as_str())
                    && replacement.state.requests.load(Ordering::Relaxed) > 0,
                "new submission did not authorize the new default"
            );
            let same_content = fixture.images.prepare_boot(&default, &manifest).await?;
            ensure!(
                Arc::ptr_eq(&warm.files, &same_content.files)
                    && warm.reference != same_content.reference,
                "identical content must share files and keep distinct approved references"
            );
            backend.stop_instance(&handle, Some(Duration::ZERO)).await?;
            let launch = request.launch.as_mut().context("retry launch identity")?;
            launch.previous_attempt = Some(launch.attempt);
            launch.attempt += 1;

            request.boot = Some(same_content);
            let changed = backend.create_instance(request.clone()).await;
            ensure!(
                changed.is_err_and(|error| error.to_string().contains("changed the admitted")),
                "retry accepted a different repository for the same content"
            );

            request.boot = Some(warm);
            let retry = backend.create_instance(request).await?;
            ensure!(retry == handle, "warm retry lost its owned VM");
            backend.prepare_instance(&retry).await?;
            backend.configure_instance_networks(&retry, &[]).await?;
            backend.start_instance(&retry).await?;

            ensure!(
                original_state.requests.load(Ordering::Relaxed) == original_requests,
                "warm launch or new admission unexpectedly contacted the old repository"
            );

            Ok(())
        })
        .await
}

/// Uses public job admission on a node that advertises OCI execution only.
async fn submit_on_oci_node(
    fixture: &Fixture,
    images: Arc<ImageService>,
) -> Result<ResolvedExecution> {
    LocalSet::new()
        .run_until(Box::pin(async {
            let node = HeadlessNode::new_with_config(HeadlessConfig {
                images: Some(images),
                runtime_set: Some(RuntimeSet::singleton(
                    "in-memory",
                    new_in_memory_runtime_backend(),
                )),
                ..Default::default()
            })
            .await?;

            let result = async {
                let path = fixture._directory.path().join("admission.sock");
                let socket = node.start_local_admin_socket_at(path).await?;
                let client = ClientConfig {
                    socket: Some(socket),
                    ..Default::default()
                };
                let manifest = serde_json::from_value(json!({
                    "name": "approved-boot-repository",
                    "execution_platform": "microvm",
                    "execution": {
                        "image": fixture._registry.image(),
                        "resources": {
                            "cpu_millis": 500,
                            "memory_mb": 64,
                        },
                    },
                }))?;

                let job = jobs::run_manifest(&client, &manifest).await?;
                let saved = node
                    .controllers
                    .jobs
                    .inspect_job(Uuid::parse_str(&job.id)?)?
                    .context("accepted job")?;

                saved
                    .execution
                    .resolved_execution
                    .context("approved execution")
            }
            .await;
            let shutdown = node.shutdown().await;

            let accepted = result?;
            shutdown?;
            Ok(accepted)
        }))
        .await
}

/// Serves the already signed artifact through a registry with independently controlled access.
async fn signed_boot_registry(boot: &PreparedBoot) -> Result<(Registry, String)> {
    const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
    const EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";

    let index = std::fs::read(boot.files.directory.join("index.json"))?;
    let index_digest = digest(&index);
    let signature = std::fs::read(boot.files.directory.join("signature.json"))?;
    let signature_manifest = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": MANIFEST,
        "artifactType": BUNDLE_MEDIA_TYPE,
        "subject": descriptor(INDEX, &index),
        "config": descriptor(EMPTY_CONFIG, b"{}"),
        "layers": [descriptor(BUNDLE_MEDIA_TYPE, &signature)],
    }))?;
    let referrers = serde_json::to_vec(&json!({
        "schemaVersion": 2,
        "mediaType": INDEX,
        "manifests": [descriptor(MANIFEST, &signature_manifest)],
    }))?;

    let mut blobs = BTreeMap::from([
        (digest(b"{}"), b"{}".to_vec()),
        (digest(&signature), signature),
        (digest(&signature_manifest), signature_manifest),
    ]);
    for name in [
        "manifest.json",
        "boot.json",
        "kernel",
        "kernel.config",
        "initramfs.cpio",
    ] {
        let bytes = std::fs::read(boot.files.directory.join(name))?;
        blobs.insert(digest(&bytes), bytes);
    }

    let registry = Registry::start(&Artifact {
        manifest: index,
        digest: index_digest.clone(),
        blobs,
    })
    .await;
    registry.state.content.lock().insert(
        format!("/v2/application/referrers/{index_digest}"),
        (INDEX.into(), referrers),
    );

    let reference = format!("{}/application@{index_digest}", registry.host);

    Ok((registry, reference))
}
