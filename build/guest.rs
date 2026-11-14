use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

#[path = "../crates/mantissa-guest/build/identity.rs"]
mod identity;

const KERNEL_VERSION: &str = "6.18.63";
const KERNEL_SHA256: &str = "81764a545072d160748beff4d9de2e7d95aa9f16e8261110288f067a2cc61d71";

/// Builds and exports matching guest boot artifacts without using the host's kernel.
pub fn build() -> Result<()> {
    println!("cargo:rerun-if-env-changed=MANTISSA_GUEST_CACHE");
    println!("cargo:rerun-if-env-changed=XDG_CACHE_HOME");
    println!("cargo:rerun-if-env-changed=HOME");

    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return Ok(());
    }

    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").context("guest workspace root")?);
    let out = PathBuf::from(env::var_os("OUT_DIR").context("guest build output")?);
    let target = env::var("TARGET")?;
    let arch = env::var("CARGO_CFG_TARGET_ARCH")?;
    ensure!(
        matches!(arch.as_str(), "aarch64" | "x86_64"),
        "unsupported guest architecture {arch}"
    );
    ensure!(
        env::var("HOST")? == target,
        "guest bundles currently require a native Linux build"
    );

    for path in [
        "crates/mantissa-guest",
        "crates/mantissa-protocol/schema",
        "Cargo.lock",
    ] {
        track(&root.join(path))?;
    }

    let cache = cache_directory()?;
    fs::create_dir_all(&cache)?;
    let cache = cache.canonicalize()?;

    // Cargo profiles share this cache. Keep its kernel and init artifacts stable
    // until both the embedded module and the exported bundle have been written.
    let lock = fs::File::create(cache.join("build.lock"))?;
    lock.lock().context("lock guest artifact cache")?;

    let cached_kernel = kernel(&root, &cache, &arch)?;
    let kernel = out.join("guest-kernel");
    fs::copy(&cached_kernel, &kernel)?;

    let init = init(&root, &cache, &target)?;
    let init = fs::read(init)?;
    verify_static_elf(&init)?;

    let initramfs = out.join("guest-initramfs.cpio");
    fs::write(&initramfs, initramfs_bytes(&init))?;
    let kernel_digest = sha256(&kernel)?;
    let init_digest = format!("{:x}", Sha256::digest(&init));

    let module = format!(
        r#"pub static BUNDLE: GuestBundle = GuestBundle {{
    kernel: include_bytes!({kernel:?}),
    initramfs: include_bytes!({initramfs:?}),
    kernel_version: {KERNEL_VERSION:?},
    kernel_sha256: {kernel_digest:?},
    init_sha256: {init_digest:?},
}};
"#,
    );
    fs::write(out.join("embedded_guest.rs"), module)?;

    export_bundle(
        &root,
        &out,
        &cache,
        &cached_kernel,
        &target,
        &kernel_digest,
        &init_digest,
    )?;

    Ok(())
}

/// Exports the embedded bytes and their identities for release packaging.
/// The release script reads a stable profile path instead of selecting a Cargo build hash.
fn export_bundle(
    root: &Path,
    out: &Path,
    cache: &Path,
    kernel: &Path,
    target: &str,
    kernel_digest: &str,
    init_digest: &str,
) -> Result<()> {
    // Cargo places OUT_DIR at <profile>/build/<package-hash>/out.
    let profile = out
        .ancestors()
        .nth(3)
        .context("guest output has no Cargo profile directory")?;
    let bundle = profile.join("mantissa-guest");
    fs::create_dir_all(&bundle)?;
    fs::copy(out.join("guest-kernel"), bundle.join("kernel"))?;
    fs::copy(
        out.join("guest-initramfs.cpio"),
        bundle.join("initramfs.cpio"),
    )?;

    let (protocol, build) = identity::fingerprint(&root.join("crates/mantissa-guest"), target)?;
    fs::write(
        bundle.join("manifest"),
        format!(
            "target={target}
protocol={protocol}
build={build}
kernel_version={KERNEL_VERSION}
kernel_source_sha256={KERNEL_SHA256}
kernel_sha256={kernel_digest}
init_sha256={init_digest}
"
        ),
    )?;

    fs::copy(
        kernel
            .parent()
            .context("kernel cache directory")?
            .join("build/.config"),
        bundle.join("kernel.config"),
    )?;
    fs::copy(
        root.join("crates/mantissa-guest/kernel/NOTICE"),
        bundle.join("NOTICE"),
    )?;

    let archive = cache.join(format!("linux-{KERNEL_VERSION}.tar.xz"));
    ensure!(
        sha256(&archive)? == KERNEL_SHA256,
        "cached kernel license source checksum mismatch"
    );

    run(Command::new("tar")
        .arg("-xf")
        .arg(archive)
        .arg("--strip-components=1")
        .arg("-C")
        .arg(&bundle)
        .args([
            &format!("linux-{KERNEL_VERSION}/COPYING"),
            &format!("linux-{KERNEL_VERSION}/LICENSES/preferred/GPL-2.0"),
            &format!("linux-{KERNEL_VERSION}/LICENSES/exceptions/Linux-syscall-note"),
        ]))?;

    Ok(())
}

/// Keeps kernel source on the local filesystem instead of a VM's shared checkout.
/// Some shared mounts cannot represent the kernel tree's links and permissions.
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

/// Registers source files with Cargo without tracking generated guest cache artifacts.
fn track(path: &Path) -> Result<()> {
    println!("cargo:rerun-if-changed={}", path.display());
    if path.is_dir() {
        for entry in fs::read_dir(path)? {
            track(&entry?.path())?;
        }
    }

    Ok(())
}

/// Builds the pinned kernel only when its source or configuration cache entry is absent.
fn kernel(root: &Path, cache: &Path, arch: &str) -> Result<PathBuf> {
    let common = fs::read(root.join("crates/mantissa-guest/kernel/common.config"))?;
    let architecture = fs::read(root.join(format!("crates/mantissa-guest/kernel/{arch}.config")))?;
    let mut configuration = common;
    configuration.extend(architecture);

    let mut digest = Sha256::new();
    digest.update(KERNEL_SHA256);
    digest.update(&configuration);
    let key = format!("{:x}", digest.finalize());
    let directory = cache.join(format!("linux-{KERNEL_VERSION}-{arch}-{key}"));
    let artifact = directory.join("kernel");
    if artifact.is_file() {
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

/// Builds static init in a separate target directory to avoid the outer Cargo lock.
/// Static linkage keeps host dynamic libraries out of the guest boot filesystem.
fn init(root: &Path, cache: &Path, target: &str) -> Result<PathBuf> {
    let target_dir = cache.join("init");
    let mut command = Command::new(env::var_os("CARGO").context("Cargo executable")?);
    command
        .current_dir(root)
        .args([
            "build",
            "--locked",
            "--release",
            "--package",
            "mantissa-guest",
            "--bin",
            "mantissa-guest-init",
            "--target",
            target,
            "--target-dir",
        ])
        .arg(&target_dir);

    for key in [
        "RUSTC",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
    ] {
        command.env_remove(key);
    }
    command.env(
        "CARGO_ENCODED_RUSTFLAGS",
        "-Ctarget-feature=+crt-static\x1f-Clink-arg=-s",
    );

    run(&mut command)?;

    Ok(target_dir.join(target).join("release/mantissa-guest-init"))
}

/// Rejects an init binary that would require a dynamic loader absent from the initramfs.
fn verify_static_elf(bytes: &[u8]) -> Result<()> {
    ensure!(
        bytes.len() >= 64 && &bytes[..6] == b"\x7fELF\x02\x01",
        "guest init is not a 64-bit little-endian ELF"
    );

    // ELF64 places the program header table offset, entry size, and entry count
    // at these fixed positions. Inspecting that table finds loader dependencies.
    let offset = u64::from_le_bytes(bytes[32..40].try_into()?) as usize;
    let size = u16::from_le_bytes(bytes[54..56].try_into()?) as usize;
    let count = u16::from_le_bytes(bytes[56..58].try_into()?) as usize;
    ensure!(size >= 4, "invalid guest init program header size");

    for index in 0..count {
        let start = offset
            .checked_add(
                index
                    .checked_mul(size)
                    .context("guest ELF header overflow")?,
            )
            .context("guest ELF header overflow")?;
        let header = bytes
            .get(start..start + 4)
            .context("truncated guest init ELF")?;

        // PT_INTERP has type 3 and requests a loader absent from the initramfs.
        ensure!(
            u32::from_le_bytes(header.try_into()?) != 3,
            "guest init contains a dynamic interpreter"
        );
    }

    Ok(())
}

/// Creates the initramfs directly so developers do not need a prepared guest filesystem.
fn initramfs_bytes(init: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for directory in ["dev", "proc", "sys", "run", "tmp", "workload"] {
        cpio_entry(&mut bytes, directory, 0o040755, &[], 0, 0);
    }

    cpio_entry(&mut bytes, "dev/console", 0o020600, &[], 5, 1);
    cpio_entry(&mut bytes, "init", 0o100755, init, 0, 0);
    cpio_entry(&mut bytes, "TRAILER!!!", 0, &[], 0, 0);

    bytes
}

/// Writes a newc archive entry with the name and data alignment required by Linux.
fn cpio_entry(out: &mut Vec<u8>, name: &str, mode: u32, bytes: &[u8], major: u32, minor: u32) {
    // The fixed newc header uses root ownership, one link, and zero timestamps
    // and checksums. The filename size includes its terminating NUL byte.
    let header = format!(
        "070701{:08x}{mode:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{major:08x}{minor:08x}{:08x}{:08x}",
        0,
        0,
        0,
        1,
        0,
        bytes.len(),
        0,
        0,
        name.len() + 1,
        0
    );

    out.extend(header.as_bytes());
    out.extend(name.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }

    out.extend(bytes);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}

/// Computes file checksums for pinned source verification and the exported
/// bundle manifest.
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

/// Runs a guest build tool while preserving its diagnostics and exit failure.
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
