use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use mantissa_guest::model::Phase;
use mantissa_guest_build::registry::{Settings, fetch, publish};

use super::fixture::configuration;
use super::fixture::{boot_with_bundle, ready};

/// Publishes and boots a signed bundle through the Lima registry without login credentials.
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
    let settings = Settings::load(&settings.join("boot-registry.json"))?;
    let artifacts = PathBuf::from(
        std::env::var_os("MANTISSA_GUEST_ARTIFACTS")
            .context("missing explicit guest build directory")?,
    );
    let name = uuid::Uuid::new_v4().simple().to_string();

    let destination = format!("{}/boot/test-{name}:native", settings.registry);
    let directory = tempfile::tempdir()?;
    let reference = publish(&artifacts.join("oci"), &destination, &settings).await?;

    let mut untrusted_signer = settings.clone();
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

    let mirror = format!("{}/boot/mirror-{name}:native", settings.registry);
    let mirrored = publish(&artifacts.join("oci"), &mirror, &settings).await?;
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
    fetch(&mirrored, &downloaded, &settings).await?;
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
