//! Reference kernel preparation used only by the Firecracker boot test.
//! Deployments choose their kernel independently of this test fixture.

use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

const KERNEL_VERSION: &str = "6.18.63";
const KERNEL_SHA256: &str = "81764a545072d160748beff4d9de2e7d95aa9f16e8261110288f067a2cc61d71";

/// Uses a supplied test kernel or prepares the reference kernel on demand.
/// Normal Cargo builds and release packaging never call this test helper.
pub(super) fn image() -> Result<PathBuf> {
    if let Some(path) = env::var_os("MANTISSA_GUEST_TEST_KERNEL") {
        let path = PathBuf::from(path)
            .canonicalize()
            .context("resolve guest test kernel")?;
        ensure!(path.is_file(), "guest test kernel is not a file");

        return Ok(path);
    }

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let cache = cache_directory()?;
    fs::create_dir_all(&cache)?;
    let cache = cache.canonicalize()?;

    let lock = fs::File::create(cache.join("kernel.lock"))?;
    lock.lock().context("lock guest test kernel cache")?;

    build(&root, &cache, env::consts::ARCH)
}

/// Keeps the reference kernel tree off shared mounts that cannot represent its links.
fn cache_directory() -> Result<PathBuf> {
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

/// Builds the reference test kernel only when its source or configuration changes.
fn build(root: &Path, cache: &Path, arch: &str) -> Result<PathBuf> {
    let common = fs::read(root.join("tests/guest/kernel/common.config"))?;
    let architecture = fs::read(root.join(format!("tests/guest/kernel/{arch}.config")))?;
    let mut configuration = common;
    configuration.extend(architecture);

    let mut digest = Sha256::new();
    digest.update(KERNEL_SHA256);
    digest.update(&configuration);
    let key = format!("{:x}", digest.finalize());
    let directory = cache.join(format!("linux-{KERNEL_VERSION}-{arch}-{key}"));
    let artifact = directory.join("kernel");
    if artifact.is_file() {
        verify_config(&directory.join("build/.config"), arch)?;

        return Ok(artifact);
    }

    fs::create_dir_all(&directory)?;

    let archive = cache.join(format!("linux-{KERNEL_VERSION}.tar.xz"));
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
                "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-{KERNEL_VERSION}.tar.xz"
            )))?;
        ensure!(
            sha256(&partial)? == KERNEL_SHA256,
            "guest kernel source checksum mismatch"
        );
        fs::rename(partial, &archive)?;
    }

    ensure!(
        sha256(&archive)? == KERNEL_SHA256,
        "cached guest kernel source checksum mismatch"
    );

    let source = cache.join(format!("linux-{KERNEL_VERSION}-source"));
    if fs::read_to_string(source.join(".mantissa-extracted"))
        .ok()
        .as_deref()
        != Some(KERNEL_SHA256)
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
        fs::write(source.join(".mantissa-extracted"), KERNEL_SHA256)?;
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
    let config = fs::read_to_string(path)?;
    for option in [
        "BLK_DEV_INITRD",
        "BINFMT_ELF",
        "DEVTMPFS",
        "EXT4_FS",
        "VIRTIO_MMIO",
        "VIRTIO_BLK",
        "VIRTIO_NET",
        "VIRTIO_VSOCKETS",
        "PROC_FS",
        "SYSFS",
        "TMPFS",
        "INET",
        "IPV6",
        "EPOLL",
        "SIGNALFD",
        "FUTEX",
        "CGROUPS",
    ] {
        ensure!(
            config
                .lines()
                .any(|line| line == format!("CONFIG_{option}=y")),
            "guest kernel is missing built-in CONFIG_{option}"
        );
    }

    let console = "CONFIG_SERIAL_8250_CONSOLE=y";
    ensure!(
        config.lines().any(|line| line == console),
        "guest kernel is missing its serial console"
    );

    if arch == "aarch64" {
        for option in ["SERIAL_OF_PLATFORM", "RTC_DRV_PL031", "RTC_HCTOSYS"] {
            ensure!(
                config
                    .lines()
                    .any(|line| line == format!("CONFIG_{option}=y")),
                "guest kernel is missing built-in CONFIG_{option}"
            );
        }
    } else {
        for option in [
            "PVH",
            "KVM_GUEST",
            "ACPI",
            "PCI",
            "CPU_SUP_INTEL",
            "CPU_SUP_AMD",
        ] {
            ensure!(
                config
                    .lines()
                    .any(|line| line == format!("CONFIG_{option}=y")),
                "guest kernel is missing built-in CONFIG_{option}"
            );
        }
    }

    Ok(())
}

/// Verifies the source archive before the test fixture extracts or builds it.
fn sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut bytes = vec![0; 64 * 1024];
    loop {
        let count = file.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }

    Ok(format!("{:x}", digest.finalize()))
}

/// Preserves build diagnostics when preparing the reference kernel fails.
fn run(command: &mut Command) -> Result<()> {
    let status = command
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("run guest build command {command:?}"))?;
    if !status.success() {
        bail!("guest build command {command:?} failed with {status}");
    }

    Ok(())
}
