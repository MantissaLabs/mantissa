use sigstore_verify::crypto::KeyPair;

use super::*;
use crate::images::fixtures::sign_boot_index;

#[derive(Clone, Copy)]
enum CacheFailure {
    RetiredSigner,
    DamagedManifest,
}

/// A retired signing key cannot authorize another boot or disable other releases.
#[tokio::test]
async fn firecracker_boot_cache_isolates_a_retired_signer() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    check_boot_cache_recovery(CacheFailure::RetiredSigner).await
}

/// A damaged cached manifest cannot hide a running VM or block unrelated launches.
#[tokio::test]
async fn firecracker_boot_cache_isolates_a_damaged_manifest() -> Result<()> {
    if !enabled() {
        return Ok(());
    }

    check_boot_cache_recovery(CacheFailure::DamagedManifest).await
}

/// Caches two signed indexes, reopens the worker, then verifies VM and disk ownership.
async fn check_boot_cache_recovery(failure: CacheFailure) -> Result<()> {
    let _serial = PRIVILEGED_TEST.lock().await;
    let mut fixture = Fixture::new().await?;
    let original = fixture.boot().await?;
    let original_cache = original.files.directory.clone();
    let original_key = fixture._directory.path().join("original.pub");
    std::fs::copy(
        &fixture.config.boot_signatures.public_keys[0],
        &original_key,
    )?;

    let key = KeyPair::generate_ecdsa_p256()?;
    let new_public_key = key.public_key_der()?.to_pem();
    let new_key = fixture._directory.path().join("replacement.pub");
    std::fs::write(&new_key, &new_public_key)?;

    // A fresh signature covers a distinct OCI index for the same guest files.
    let mut index = std::fs::read(original_cache.join("index.json"))?;
    index.push(b'\n');
    let signature = sign_boot_index(&index, &key);
    let (registry, replacement) =
        registry::serve_boot_files_with_signature(&original.files.directory, index, signature)
            .await?;
    drop(original);

    fixture.config.boot_signatures.public_keys = vec![original_key.clone(), new_key];
    fixture.image_config.registries.insert(
        registry.host.clone(),
        RegistryConfig {
            allow_http: true,
            ..Default::default()
        },
    );
    fixture.reopen_images();

    fixture
        .with_cleanup(async |fixture, active| {
            let backend = active.as_ref().context("worker backend")?;
            let manifest = fixture
                .accepted
                .platform(std::env::consts::ARCH)?
                .boot_manifest_digest
                .clone()
                .context("boot manifest")?;
            fixture.images.prepare_boot(&replacement, &manifest).await?;
            let handle = fixture.start_vm(backend, "original-guest").await?;
            let id = Uuid::parse_str(&handle)?;
            let record = fixture.store.get(id)?.context("original VM record")?;

            match failure {
                CacheFailure::RetiredSigner => {
                    std::fs::write(&original_key, b"invalid trust configuration")?;
                    backend.check_health().await?;

                    ensure!(
                        fixture.boot().await.is_err_and(|error| {
                            matches!(
                                error.downcast_ref::<ImageError>(),
                                Some(ImageError::Verification(_))
                            )
                        }),
                        "the guest accepted a malformed verification key"
                    );

                    std::fs::write(&original_key, &new_public_key)?;

                    ensure!(
                        fixture.boot().await.is_err_and(|error| {
                            matches!(
                                error.downcast_ref::<ImageError>(),
                                Some(ImageError::Verification(_))
                            )
                        }),
                        "warm boot approval survived replacement of its verification key"
                    );
                }
                CacheFailure::DamagedManifest => {
                    std::fs::write(original_cache.join("manifest.json"), b"damaged manifest")?;
                }
            }

            fixture.reopen_backend(active).await?;
            let backend = active.as_ref().context("recovered worker backend")?;
            backend.check_health().await?;
            let recovered = fixture.store.get(id)?.context("recovered VM record")?;
            let info = backend.inspect_instance(&handle).await?;

            ensure!(
                info.state.running == Some(true) && recovered.process == record.process,
                "recovery did not keep the original VM available for inspection"
            );
            ensure!(
                original_cache.is_dir(),
                "recovery removed files still mounted by a jail"
            );
            ensure!(
                fixture.boot().await.is_err_and(|error| {
                    matches!(
                        error.downcast_ref::<ImageError>(),
                        Some(ImageError::Verification(_))
                    )
                }),
                "recovery offered the rejected boot files for another launch"
            );

            let original_reference = fixture
                .accepted
                .boot_bundle_reference
                .replace(replacement)
                .context("original boot reference")?;
            let requests = registry.state.requests.load(Ordering::Relaxed);
            let healthy = fixture.start_vm(backend, "replacement-guest").await?;

            ensure!(
                backend.inspect_instance(&healthy).await?.state.running == Some(true),
                "the verified release could not start after recovery"
            );
            ensure!(
                registry.state.requests.load(Ordering::Relaxed) == requests,
                "recovery discarded the healthy cached release"
            );

            backend.stop_instance(&handle, Some(Duration::ZERO)).await?;
            backend.remove_instance(&handle, false, false).await?;
            let charged_before = fixture.images.reserved_storage_bytes().await?;
            let rejected_bytes = std::fs::read_dir(&original_cache)?
                .map(|entry| Ok(entry?.metadata()?.len()))
                .sum::<std::io::Result<u64>>()?;

            backend.check_health().await?;
            let charged_after = fixture.images.reserved_storage_bytes().await?;

            ensure!(
                !original_cache.exists(),
                "unmounted rejected cache entry was left behind"
            );
            ensure!(
                charged_before.checked_sub(charged_after) == Some(rejected_bytes),
                "cleanup did not release exactly the rejected entry's storage charge"
            );

            let download = fixture
                .images
                .prepare_boot(&original_reference, &manifest)
                .await;
            match failure {
                CacheFailure::RetiredSigner => ensure!(
                    matches!(download, Err(ImageError::Verification(_))),
                    "a cold download accepted the retired key"
                ),
                CacheFailure::DamagedManifest => {
                    let repaired =
                        download.context("download a fresh copy of the damaged bundle")?;
                    ensure!(
                        repaired.files.directory == original_cache,
                        "fresh bundle did not replace the rejected cache entry"
                    );
                }
            }

            Ok(())
        })
        .await
}
