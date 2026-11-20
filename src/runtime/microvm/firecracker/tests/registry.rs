use base64::{Engine, engine::general_purpose::STANDARD};

use super::*;
use crate::images::ImageError;
use crate::images::fixtures::{INDEX, MANIFEST, descriptor, digest};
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
    let registry = signed_boot_registry(&boot).await?;

    let login = STANDARD.encode("boot-reader:fixture-password");
    *registry.state.authorization.lock() = Some(format!("Basic {login}"));

    let root = fixture._directory.path();
    let credentials = root.join("boot-auth.json");
    let docker_config = json!({ "auths": { &registry.host: { "auth": login } } });
    std::fs::write(&credentials, serde_json::to_vec(&docker_config)?)?;

    let mut config = fixture.config.clone();
    config.state_root = root.join("private-registry-state");
    config.cache_root = root.join("private-registry-cache");
    config.boot_bundle = Some(format!(
        "{}/application@{}",
        registry.host, boot.index_digest
    ));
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
    let index = accepted
        .boot_bundle_digest
        .as_deref()
        .context("accepted boot index")?;
    let platform = accepted.platform(std::env::consts::ARCH)?;
    let manifest = platform
        .boot_manifest_digest
        .as_deref()
        .context("accepted boot manifest")?;
    let prepared = images.prepare_boot(index, manifest).await?;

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
    let retry = images.prepare_boot(index, manifest).await?;

    assert!(
        Arc::ptr_eq(&prepared, &retry),
        "retry did not reuse the verified boot files"
    );
    assert_eq!(registry.state.requests.load(Ordering::Relaxed), requests);

    Ok(())
}

/// Serves the already signed artifact through a registry with independently controlled access.
async fn signed_boot_registry(boot: &PreparedBoot) -> Result<Registry> {
    const BUNDLE_MEDIA_TYPE: &str = "application/vnd.dev.sigstore.bundle.v0.3+json";
    const EMPTY_CONFIG: &str = "application/vnd.oci.empty.v1+json";

    let index = std::fs::read(boot.directory.join("index.json"))?;
    let signature = std::fs::read(boot.directory.join("signature.json"))?;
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
        let bytes = std::fs::read(boot.directory.join(name))?;
        blobs.insert(digest(&bytes), bytes);
    }

    let registry = Registry::start(&Artifact {
        manifest: index,
        digest: boot.index_digest.clone(),
        blobs,
    })
    .await;
    registry.state.content.lock().insert(
        format!("/v2/application/referrers/{}", boot.index_digest),
        (INDEX.into(), referrers),
    );

    Ok(registry)
}
