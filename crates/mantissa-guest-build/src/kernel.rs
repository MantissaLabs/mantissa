//! Explicit reference kernel preparation using release-owned sources and configurations.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::{check_tool, release, sha256};

/// Prepares the reference kernel only through the explicit guest artifact command.
pub fn image() -> Result<PathBuf> {
    ensure!(
        env::consts::OS == "linux" && matches!(env::consts::ARCH, "aarch64" | "x86_64"),
        "guest kernel builds require native Linux ARM64 or AMD64"
    );

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let cache = cache_directory()?;
    fs::create_dir_all(&cache)?;
    let cache = cache.canonicalize()?;
    ensure!(
        !cache.starts_with(&root),
        "guest build cache must be outside the checkout"
    );

    let lock = fs::File::create(cache.join("kernel.lock"))?;
    lock.lock().context("lock reference guest kernel cache")?;

    build(&root, &cache, env::consts::ARCH)
}

/// Keeps the reference kernel tree off shared mounts that cannot represent its links.
pub fn cache_directory() -> Result<PathBuf> {
    if let Some(path) = env::var_os("MANTISSA_GUEST_CACHE") {
        return Ok(PathBuf::from(path));
    }
    if let Some(path) = env::var_os("XDG_CACHE_HOME") {
        return Ok(PathBuf::from(path).join("mantissa/guest"));
    }

    Ok(
        PathBuf::from(env::var_os("HOME").context("HOME is required for the guest build cache")?)
            .join(".cache/mantissa/guest"),
    )
}

/// Builds the release reference kernel only when its source or configuration changes.
fn build(root: &Path, cache: &Path, arch: &str) -> Result<PathBuf> {
    let release = release()?;
    let kernel = release.kernel;
    let version = &kernel.version;
    let checksum = &kernel.sha256;
    let common = fs::read(root.join("guest/kernel/common.config"))?;
    let architecture = fs::read(root.join(format!("guest/kernel/{arch}.config")))?;
    let mut configuration = common;
    configuration.extend(architecture);

    let mut digest = Sha256::new();
    digest.update(checksum);
    digest.update(&configuration);
    digest.update(&release.tools.gcc);
    digest.update(&release.tools.binutils);
    digest.update(&release.tools.make);
    let key = format!("{:x}", digest.finalize());
    let directory = cache.join(format!("linux-{version}-{arch}-{key}"));
    let artifact = directory.join("kernel");
    if artifact.is_file() {
        verify_config(&directory.join("build/.config"), arch)?;

        return Ok(artifact);
    }

    check_tool(
        Command::new("gcc").arg("-dumpfullversion"),
        &release.tools.gcc,
    )?;
    check_tool(Command::new("ld").arg("--version"), &release.tools.binutils)?;
    check_tool(Command::new("make").arg("--version"), &release.tools.make)?;

    fs::create_dir_all(&directory)?;

    let archive = cache.join(format!("linux-{version}.tar.xz"));
    if !archive.is_file() {
        let partial = archive.with_extension("partial");
        run(Command::new("curl")
            .args([
                "--fail",
                "--location",
                "--retry",
                "3",
                "--connect-timeout",
                "15",
                "--max-time",
                "600",
                "--proto",
                "=https",
                "--proto-redir",
                "=https",
                "--output",
            ])
            .arg(&partial)
            .arg(format!(
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{version}.tar.xz"
            )))?;
        ensure!(
            sha256(&partial)? == *checksum,
            "guest kernel source checksum mismatch"
        );
        fs::rename(partial, &archive)?;
    }

    ensure!(
        sha256(&archive)? == *checksum,
        "cached guest kernel source checksum mismatch"
    );

    let source = cache.join(format!("linux-{version}-source"));
    if fs::read_to_string(source.join(".mantissa-extracted"))
        .ok()
        .as_deref()
        != Some(checksum.as_str())
    {
        if source.exists() {
            fs::remove_dir_all(&source)?;
        }
        fs::create_dir_all(&source)?;
        run(Command::new("tar")
            .arg("-xf")
            .arg(&archive)
            .arg("--strip-components=1")
            .arg("-C")
            .arg(&source))?;
        fs::write(source.join(".mantissa-extracted"), checksum)?;
    }

    let build = directory.join("build");
    fs::create_dir_all(&build)?;
    let config = directory.join("kernel.config");
    fs::write(&config, configuration)?;
    let kernel_arch = if arch == "aarch64" { "arm64" } else { "x86_64" };
    let mut configure = make(&source, &build, kernel_arch);
    configure
        .env("KCONFIG_ALLCONFIG", &config)
        .arg("allnoconfig");
    run(&mut configure)?;
    verify_config(&build.join(".config"), arch)?;

    let target = if arch == "aarch64" {
        "Image"
    } else {
        "vmlinux"
    };
    run(make(&source, &build, kernel_arch)
        .arg(format!(
            "-j{}",
            env::var("NUM_JOBS").unwrap_or_else(|_| "2".into())
        ))
        .arg(target))?;

    let built = if arch == "aarch64" {
        build.join("arch/arm64/boot/Image")
    } else {
        build.join("vmlinux")
    };
    let partial = directory.join("kernel.partial");
    fs::copy(built, &partial)?;
    fs::rename(partial, &artifact)?;

    Ok(artifact)
}

/// Prepares make without Cargo's job flags and fixes kernel build metadata for reuse.
fn make(source: &Path, output: &Path, arch: &str) -> Command {
    let mut command = Command::new("make");
    command
        .arg("-C")
        .arg(source)
        .arg(format!("O={}", output.display()))
        .arg(format!("ARCH={arch}"));
    command
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS");
    command
        .env("KBUILD_BUILD_USER", "mantissa")
        .env("KBUILD_BUILD_HOST", "guest")
        .env("KBUILD_BUILD_TIMESTAMP", "1970-01-01 00:00:00 UTC")
        .env("KBUILD_BUILD_VERSION", "1");

    command
}

/// Rejects kernels whose resolved configuration lacks a required built-in guest driver.
fn verify_config(path: &Path, arch: &str) -> Result<()> {
    mantissa_guest::artifact::verify_kernel_configuration(&fs::read_to_string(path)?, arch)
}

/// Preserves build diagnostics when preparing the reference kernel fails.
fn run(command: &mut Command) -> Result<()> {
    let status = command
        .stdout(Stdio::from(std::io::stderr()))
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("run guest build command {command:?}"))?;
    if !status.success() {
        bail!("guest build command {command:?} failed with {status}");
    }

    Ok(())
}
