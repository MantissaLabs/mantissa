use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa_guest::model::Phase;
use mantissa_guest_build::registry::{Settings, fetch, publish};

use super::configuration::configuration;
use super::fixture::{boot_with_bundle, ready};

/// Uses the real private registry to verify signatures, repository permissions, and
/// booted bytes.
#[tokio::test(flavor = "current_thread")]
async fn guest_boots_bundle_fetched_from_local_registry() -> Result<()> {
    if std::env::var_os("MANTISSA_RUN_GUEST_TESTS").is_none() {
        return Ok(());
    }

    tokio::task::LocalSet::new()
        .run_until(async {
            tokio::time::timeout(Duration::from_secs(120), exercise_registry()).await?
        })
        .await
}

/// Keeps all test references unique while checking the same published bundle through a
/// second repository.
async fn exercise_registry() -> Result<()> {
    let settings = PathBuf::from(
        std::env::var_os("MANTISSA_DEV_REGISTRY_SETTINGS")
            .context("local Firecracker tests require development registry settings")?,
    );
    let publisher = Settings::load(&settings.join("boot-publisher.json"))?;
    let puller = Settings::load(&settings.join("boot-puller.json"))?;
    let mut application_publisher = Settings::load(&settings.join("application-publisher.json"))?;
    let artifacts = PathBuf::from(
        std::env::var_os("MANTISSA_GUEST_ARTIFACTS")
            .context("missing explicit guest build directory")?,
    );
    let name = uuid::Uuid::new_v4().simple().to_string();

    // Supply a valid signing key to both unauthorized accounts so registry permissions,
    // rather than missing local signing material, must reject their uploads.
    application_publisher.signing_key = publisher.signing_key.clone();
    let mut read_only_publisher = puller.clone();
    read_only_publisher.signing_key = publisher.signing_key.clone();

    let destination = format!("{}/boot/test-{name}:native", publisher.registry);
    let directory = tempfile::tempdir()?;

    ensure!(
        publish(&artifacts.join("oci"), &destination, &application_publisher)
            .await
            .is_err(),
        "application credentials published a boot bundle"
    );
    let reference = publish(&artifacts.join("oci"), &destination, &publisher).await?;
    ensure!(
        publish(&artifacts.join("oci"), &destination, &read_only_publisher)
            .await
            .is_err(),
        "pull credentials published a boot bundle"
    );

    let mut invalid_credentials = puller.clone();
    invalid_credentials.password.push_str("invalid");

    ensure!(
        fetch(
            &reference,
            &directory.path().join("unauthorized"),
            &invalid_credentials
        )
        .await
        .is_err(),
        "invalid credentials downloaded a boot bundle"
    );
    ensure!(
        !directory.path().join("unauthorized").exists(),
        "rejected download published local files"
    );

    let mut untrusted_signer = puller.clone();
    untrusted_signer.verification_key =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/images/sigstore/key.pub");
    ensure!(
        fetch(
            &reference,
            &directory.path().join("untrusted"),
            &untrusted_signer
        )
        .await
        .is_err(),
        "untrusted signing key accepted a boot bundle"
    );
    ensure!(
        !directory.path().join("untrusted").exists(),
        "untrusted download published local files"
    );

    let mirror = format!("{}/boot/mirror-{name}:native", publisher.registry);
    let mirrored = publish(&artifacts.join("oci"), &mirror, &publisher).await?;
    let source_reference: oci_client::Reference = reference.parse()?;
    let mirror_reference: oci_client::Reference = mirrored.parse()?;
    let source_digest = source_reference
        .digest()
        .context("published boot reference has no digest")?;
    let mirror_digest = mirror_reference
        .digest()
        .context("mirrored boot reference has no digest")?;

    ensure!(
        source_digest == mirror_digest,
        "copying the boot bundle changed its index digest"
    );

    let downloaded = directory.path().join("downloaded");
    fetch(&mirrored, &downloaded, &puller).await?;
    mantissa_guest_build::bundle::verify(&downloaded)?;

    let (mut vm, identity) = boot_with_bundle(None, None, &[], &downloaded)?;
    let client = ready(&mut vm, &identity).await?;
    client.configure(&configuration(&vm)).await?;

    ensure!(
        client.start().await?.phase == Phase::Running,
        "registry-delivered guest did not start its application"
    );

    let logs = tokio::time::timeout(Duration::from_secs(5), client.logs(0, true)).await??;

    ensure!(
        logs.entries
            .iter()
            .any(|entry| entry.bytes == b"ready:configured\n"),
        "registry-delivered guest returned unexpected application output: {logs:?}"
    );

    client.stop(Duration::from_millis(100)).await?;

    Ok(())
}
