use std::sync::Arc;
use std::sync::atomic::Ordering;

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::json;
use tokio::sync::Semaphore;

use super::config::{ImagesConfig, RegistryConfig};
use super::fixtures::{Artifact, Registry, simple_layer};
use super::registry::RegistrySession;
use super::*;
use crate::config::MicrovmRuntimeConfig;
use crate::runtime::registry_auth::RegistryAuth;
use crate::workload::model::ExecutionPlatform;
use crate::workload::types::ExecutionSpec;

/// Enables plaintext only for the test's private local registry address.
fn configuration(registry: &Registry) -> ImagesConfig {
    let mut config = ImagesConfig::default();
    config.registries.insert(
        registry.host.clone(),
        RegistryConfig {
            allow_http: true,
            ..Default::default()
        },
    );

    config
}

/// Creates a fresh upstream client so each access check observes the registry's current policy.
async fn session(
    registry: &Registry,
    config: ImagesConfig,
    auth: Option<&RegistryAuth>,
) -> RegistrySession {
    RegistrySession::new(
        &registry.image(),
        auth,
        Arc::new(config),
        Arc::new(Semaphore::new(4)),
    )
    .await
    .unwrap()
}

/// Uses real serialized public execution input, including caller-supplied resolved metadata.
fn execution(registry: &Registry) -> ExecutionSpec<uuid::Uuid> {
    serde_json::from_value(json!({
        "image": registry.image(),
        "cpu_millis": 100,
        "memory_bytes": 64 * 1024 * 1024,
    }))
    .unwrap()
}

/// Every new submission reauthorizes and resolves a changed tag rather than trusting saved metadata.
#[tokio::test]
async fn image_admission_reauthorizes_and_tracks_changed_tags() {
    let first = Artifact::new(
        "arm64",
        vec![simple_layer(&[("first", b"first")])],
        json!({}),
        false,
    );
    let registry = Registry::start(&first).await;
    let service = ImageService::new(
        configuration(&registry),
        MicrovmRuntimeConfig::default(),
        None,
    );
    let mut request = execution(&registry);

    service
        .resolve_new(&mut request, ExecutionPlatform::Oci, None)
        .await
        .unwrap();
    let accepted = request.resolved_execution.clone().unwrap();

    assert_eq!(accepted.image_digest, first.digest);
    let source = registry.image();
    let original: oci_client::Reference = source.parse().expect("valid image reference");
    let pinned = oci_client::Reference::with_digest(
        original.registry().to_owned(),
        original.repository().to_owned(),
        first.digest.clone(),
    );
    assert_eq!(
        accepted.source_reference,
        pinned.whole(),
        "the saved revision identifies the exact repository and manifest"
    );
    assert_eq!(accepted.image_platforms[0].architecture, "aarch64");

    let second = Artifact::new(
        "arm64",
        vec![simple_layer(&[("second", b"second")])],
        json!({}),
        true,
    );
    registry.publish(&second);

    service
        .resolve_new(&mut request, ExecutionPlatform::Oci, None)
        .await
        .unwrap();

    assert_eq!(
        request.resolved_execution.as_ref().unwrap().image_digest,
        second.digest
    );

    *registry.state.authorization.lock() = Some(format!("Basic {}", STANDARD.encode("user:new")));
    request.resolved_execution = Some(accepted);
    assert!(matches!(
        service
            .resolve_new(&mut request, ExecutionPlatform::Oci, None)
            .await,
        Err(ImageError::Authorization(_))
    ));
    assert!(request.resolved_execution.is_none());

    let auth = RegistryAuth {
        registry: registry.host.clone(),
        username: Some("user".into()),
        password: Some("new".into()),
        identity_token: None,
        registry_token: None,
    };
    service
        .resolve_new(&mut request, ExecutionPlatform::Oci, Some(auth))
        .await
        .unwrap();
    assert_eq!(
        request.resolved_execution.unwrap().image_digest,
        second.digest
    );
}

/// Multi-architecture selection records each covered Linux manifest with normalized host names.
#[tokio::test]
async fn image_indexes_cover_supported_linux_platforms() {
    let arm64 = Artifact::new("arm64", vec![], json!({}), false);
    let amd64 = Artifact::new("amd64", vec![], json!({}), false);
    let index = Artifact::index(&[("arm64", &arm64), ("amd64", &amd64)]);
    let registry = Registry::start(&index).await;

    let (digest, images, _) = session(&registry, configuration(&registry), None)
        .await
        .resolve()
        .await
        .unwrap();

    assert_eq!(digest, index.digest);
    assert_eq!(
        images
            .iter()
            .map(|image| image.architecture.as_str())
            .collect::<Vec<_>>(),
        ["aarch64", "x86_64"]
    );
    let arm64_manifest = images
        .iter()
        .find(|image| image.architecture == "aarch64")
        .unwrap();
    let amd64_manifest = images
        .iter()
        .find(|image| image.architecture == "x86_64")
        .unwrap();

    assert_eq!(arm64_manifest.digest, arm64.digest);
    assert_eq!(amd64_manifest.digest, amd64.digest);

    let wrong = Artifact::index(&[("amd64", &arm64)]);
    registry.publish(&wrong);

    assert!(matches!(
        session(&registry, configuration(&registry), None)
            .await
            .resolve()
            .await,
        Err(ImageError::Verification(_))
    ));
}

/// Descriptor tampering and bounded transport errors cannot become accepted execution metadata.
#[tokio::test]
async fn image_resolution_rejects_corruption_and_oversized_manifests() {
    let artifact = Artifact::new("amd64", vec![], json!({}), false);
    let registry = Registry::start(&artifact).await;
    let mut limited = configuration(&registry);
    limited.max_manifest_bytes = 32;

    assert!(matches!(
        session(&registry, limited, None).await.resolve().await,
        Err(ImageError::Limit(_))
    ));

    let config_digest = artifact.blobs.keys().next().unwrap();
    {
        let mut content = registry.state.content.lock();
        let (_, configuration_bytes) = content
            .get_mut(&format!("/v2/application/blobs/{config_digest}"))
            .unwrap();
        configuration_bytes.push(b' ');
    }

    assert!(
        session(&registry, configuration(&registry), None)
            .await
            .resolve()
            .await
            .is_err()
    );
    assert!(registry.state.requests.load(Ordering::Relaxed) >= 2);
}

/// Configured signature enforcement rejects unsigned images before application blobs are trusted.
#[tokio::test]
async fn image_signature_policy_rejects_unsigned_manifests() {
    let artifact = Artifact::new("arm64", vec![], json!({}), false);
    let registry = Registry::start(&artifact).await;
    let mut config = configuration(&registry);
    config.signatures.required = true;

    assert!(matches!(
        session(&registry, config, None).await.resolve().await,
        Err(ImageError::Verification(_))
    ));
}

/// Warm bytes authorize only their accepted execution, including after credential revocation and restart.
#[tokio::test]
async fn image_service_keeps_accepted_offline_access_separate_from_new_authorization() {
    if std::env::var_os("MANTISSA_RUN_IMAGE_TESTS").is_none() {
        return;
    }

    assert_eq!(unsafe { libc::geteuid() }, 0);

    let artifact = Artifact::new(
        if std::env::consts::ARCH == "aarch64" {
            "arm64"
        } else {
            "amd64"
        },
        vec![simple_layer(&[("file", b"data")])],
        json!({
            "Cmd": ["/file"],
        }),
        false,
    );
    let registry = Registry::start(&artifact).await;
    *registry.state.authorization.lock() = Some(format!("Basic {}", STANDARD.encode("user:old")));
    let boot_artifact = Artifact::boot_metadata();
    let boot_registry = Registry::start(&boot_artifact).await;
    let directory = tempfile::tempdir_in("/var/tmp").unwrap();
    let key = sigstore_verify::crypto::KeyPair::generate_ecdsa_p256().unwrap();
    let public_key = directory.path().join("boot.pub");
    std::fs::write(&public_key, key.public_key_der().unwrap().to_pem()).unwrap();
    boot_registry.publish_boot_signature(
        &boot_artifact.manifest,
        super::fixtures::sign_boot_index(&boot_artifact.manifest, &key),
    );

    let runtime = MicrovmRuntimeConfig {
        cache_root: directory.path().join("cache"),
        state_root: directory.path().join("runtime"),
        boot_bundle: Some(format!(
            "{}/application@{}",
            boot_registry.host, boot_artifact.digest
        )),
        boot_signatures: super::config::SignaturePolicy {
            required: true,
            public_keys: vec![public_key],
            ..Default::default()
        },
        preparation_cpu_millis: 1000,
        preparation_memory_bytes: 256 << 20,
        ..Default::default()
    };
    let mut config = configuration(&registry);
    config.registries.insert(
        boot_registry.host.clone(),
        RegistryConfig {
            allow_http: true,
            ..Default::default()
        },
    );
    let database = Arc::new(
        mantissa_store::database::Database::create(directory.path().join("state.redb")).unwrap(),
    );
    let service = ImageService::new(config.clone(), runtime.clone(), Some(database.clone()));
    let auth = RegistryAuth {
        registry: registry.host.clone(),
        username: Some("user".into()),
        password: Some("old".into()),
        identity_token: None,
        registry_token: None,
    };
    let mut request = execution(&registry);
    service
        .resolve_new(&mut request, ExecutionPlatform::MicroVm, Some(auth.clone()))
        .await
        .unwrap();
    let accepted = request.resolved_execution.clone().unwrap();
    let base = service
        .prepare_application(&accepted, Some(auth.clone()), None)
        .await
        .unwrap();
    drop(base);

    *registry.state.authorization.lock() = Some(format!("Basic {}", STANDARD.encode("user:new")));
    assert!(
        service
            .cached_application(&accepted)
            .await
            .unwrap()
            .is_some()
    );
    assert!(matches!(
        service
            .resolve_new(&mut request, ExecutionPlatform::MicroVm, Some(auth.clone()))
            .await,
        Err(ImageError::Authorization(_))
    ));
    let mut rotated = auth.clone();
    rotated.password = Some("new".into());
    service
        .resolve_new(&mut request, ExecutionPlatform::MicroVm, Some(rotated))
        .await
        .unwrap();
    assert_eq!(request.resolved_execution.as_ref().unwrap(), &accepted);
    drop((service, registry));

    let service = ImageService::new(config, runtime, Some(database));
    let cached = service
        .cached_application(&accepted)
        .await
        .unwrap()
        .unwrap();
    let private = service
        .private_application(
            ImageOwner {
                workload_id: uuid::Uuid::new_v4(),
                task_epoch: 1,
                launch_attempt: 1,
            },
            &cached,
        )
        .await
        .unwrap();
    assert!(private.is_private());
    assert!(matches!(
        service
            .resolve_new(&mut request, ExecutionPlatform::MicroVm, Some(auth))
            .await,
        Err(ImageError::Transport(_))
    ));
    assert!(request.resolved_execution.is_none());
    service
        .release_application(private.lease_id.unwrap())
        .await
        .unwrap();
}
