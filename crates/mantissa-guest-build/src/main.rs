use std::env;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

use anyhow::{Context, Result, ensure};
use mantissa_guest::artifact::Programs;
use mantissa_guest_build::{bundle, check_tool, kernel, release, sha256};

/// Runs explicit local guest builds and artifact operations outside ordinary host builds.
fn main() -> Result<()> {
    let arguments = env::args().skip(1).collect::<Vec<_>>();
    match arguments.as_slice() {
        [command, directory] if command == "build" => build(Path::new(directory), false),
        [command, directory] if command == "build-nvidia" => build(Path::new(directory), true),
        [command, directory] if command == "verify" => verify(Path::new(directory)),
        [command, directory] if command == "bundle" => {
            bundle::build(Path::new(directory), &kernel::image(false)?, false)
        }
        #[cfg(feature = "registry")]
        [command, archive, reference, settings] if command == "publish" => {
            registry_command(async {
                let settings = mantissa_guest_build::registry::Settings::load(Path::new(settings))?;
                let reference = mantissa_guest_build::registry::publish(
                    Path::new(archive),
                    reference,
                    &settings,
                )
                .await?;
                println!("{reference}");

                Ok(())
            })
        }
        #[cfg(feature = "registry")]
        [command, directory, archive, signing_key, verification_key] if command == "archive" => {
            let digest = mantissa_guest_build::registry::write_signed_archive(
                Path::new(directory),
                Path::new(archive),
                Path::new(signing_key),
                Path::new(verification_key),
            )?;
            println!("{digest}");

            Ok(())
        }
        #[cfg(feature = "registry")]
        [command, archive, output, verification_key] if command == "unpack" => {
            mantissa_guest_build::registry::unpack_signed_archive(
                Path::new(archive),
                Path::new(output),
                Path::new(verification_key),
            )
        }
        #[cfg(feature = "registry")]
        [command, reference, directory, settings] if command == "fetch" => {
            registry_command(async {
                let settings = mantissa_guest_build::registry::Settings::load(Path::new(settings))?;
                mantissa_guest_build::registry::fetch(reference, Path::new(directory), &settings)
                    .await
            })
        }
        [command, output, arm64, amd64] if command == "release-indexes" => {
            bundle::release_indexes(Path::new(output), Path::new(arm64), Path::new(amd64))
        }
        [command, output, arm64, amd64] if command == "index" => {
            let descriptor =
                bundle::index(Path::new(output), &[Path::new(arm64), Path::new(amd64)])?;
            println!("{}", descriptor.digest);

            Ok(())
        }
        [command] if command == "kernel" => {
            println!("{}", kernel::image(false)?.display());
            Ok(())
        }
        _ => anyhow::bail!(
            "usage: mantissa-guest-build build <directory> | build-nvidia <directory> | verify <directory> | bundle <directory> | release-indexes <output> <arm64> <amd64> | index <output> <arm64> <amd64> | archive <layout> <output> <signing-key> <verification-key> | unpack <archive> <output> <verification-key> | publish <archive> <reference> <settings> | fetch <reference> <directory> <settings> | kernel"
        ),
    }
}

/// Builds the guest and sandbox helper together without invoking the host build script.
/// Separate native caches avoid Cargo lock contention and unsupported shared-mount links.
fn build(output: &Path, nvidia: bool) -> Result<()> {
    ensure!(
        env::consts::OS == "linux",
        "guest artifacts require native Linux"
    );
    ensure!(
        matches!(env::consts::ARCH, "aarch64" | "x86_64"),
        "unsupported native guest architecture"
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let release = release()?;
    check_tool(Command::new("rustc").arg("--version"), &release.tools.rust)?;
    check_tool(Command::new("capnp").arg("--version"), &release.tools.capnp)?;
    check_tool(
        Command::new("gcc").arg("-dumpfullversion"),
        &release.tools.gcc,
    )?;
    check_tool(Command::new("ld").arg("--version"), &release.tools.binutils)?;

    let cache = kernel::cache_directory()?;
    fs::create_dir_all(&cache)?;
    let cache = cache.canonicalize()?;
    ensure!(
        !cache.starts_with(&root),
        "guest build cache must be outside the checkout"
    );
    let lock = fs::File::create(cache.join("init.lock"))?;
    lock.lock().context("lock explicit guest build cache")?;

    let target = format!("{}-unknown-linux-gnu", env::consts::ARCH);
    let mut cargo = Command::new("cargo");
    cargo
        .current_dir(root)
        .args(["build", "--locked", "--release", "--target", &target])
        .args([
            "-p",
            "mantissa-guest",
            "--features",
            "mantissa-guest/init",
            "--bin",
            "mantissa-guest-init",
        ])
        .args([
            "-p",
            "mantissa-sandbox",
            "--bin",
            "mantissa-sandbox-init",
            "--target-dir",
        ])
        .arg(cache.join("init"));

    for name in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    ] {
        cargo.env_remove(name);
    }
    cargo.env(
        "CARGO_ENCODED_RUSTFLAGS",
        "-Ctarget-feature=+crt-static\x1f-Clink-arg=-s",
    );
    run(&mut cargo)?;

    fs::create_dir_all(output)?;
    let manifest_path = output.join("manifest.json");
    if manifest_path.exists() {
        fs::remove_file(&manifest_path)?;
    }

    for name in ["mantissa-guest-init", "mantissa-sandbox-init"] {
        fs::copy(
            cache.join("init").join(&target).join("release").join(name),
            output.join(name),
        )?;
    }

    let identity = identity(output)?;
    let manifest = Programs {
        architecture: env::consts::ARCH.into(),
        protocol: identity[0].clone(),
        build: identity[1].clone(),
        supervisor_sha256: sha256(&output.join("mantissa-guest-init"))?,
        sandbox_session: true,
        sandbox_gpu: true,
        sandbox_sha256: sha256(&output.join("mantissa-sandbox-init"))?,
    };
    manifest.verify(output, env::consts::ARCH)?;
    fs::write(manifest_path, serde_json::to_vec_pretty(&manifest)?)?;

    bundle::build(output, &kernel::image(nvidia)?, nvidia)?;

    verify(output)
}

/// Compares the trusted native build's reported identity with its packaged manifest.
/// Downloaded artifacts must be authenticated separately before executing this command.
fn verify(directory: &Path) -> Result<()> {
    let manifest = Programs::load(directory)?;
    manifest.verify(directory, env::consts::ARCH)?;
    let identity = identity(directory)?;
    ensure!(
        identity[0] == manifest.protocol && identity[1] == manifest.build,
        "guest executable identity mismatch"
    );
    bundle::verify(directory)?;

    Ok(())
}

/// Asks a locally built supervisor for its protocol and build without starting PID 1.
fn identity(directory: &Path) -> Result<[String; 2]> {
    let output = Command::new(directory.join("mantissa-guest-init").canonicalize()?)
        .arg("--identity")
        .output()?;
    ensure!(
        output.status.success(),
        "read native guest executable identity"
    );
    let text = String::from_utf8(output.stdout)?;
    let fields = text
        .split_whitespace()
        .map(str::to_owned)
        .collect::<Vec<_>>();

    fields
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid native guest identity reply"))
}

/// Preserves compiler diagnostics for explicit artifact builds and fails on any error.
fn run(command: &mut Command) -> Result<()> {
    let status = command
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()?;
    ensure!(
        status.success(),
        "guest artifact command failed: {command:?}"
    );

    Ok(())
}

/// Allows time for the publisher to upload both large NVIDIA boot files
/// and download them again to verify the registry before assigning a tag.
#[cfg(feature = "registry")]
fn registry_command(operation: impl std::future::Future<Output = Result<()>>) -> Result<()> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(300), operation).await?
    })
}
