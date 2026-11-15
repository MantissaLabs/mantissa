use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

/// Embeds the matching guest executable while leaving kernel selection to the runtime.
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
        "guest executables currently require a native Linux build"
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

    // Keep the cached executable stable until this build owns a separate copy.
    let lock = fs::File::create(cache.join("init.lock"))?;
    lock.lock().context("lock guest executable cache")?;

    let program = out.join("mantissa-guest-init");
    fs::copy(init(&root, &cache, &target)?, &program)?;
    let bytes = fs::read(&program)?;
    verify_static_elf(&bytes)?;

    let digest = format!("{:x}", Sha256::digest(&bytes));
    let module = format!(
        r#"#[unsafe(export_name = "MANTISSA_EMBEDDED_GUEST_PROGRAM")]
pub static PROGRAM: GuestProgram = GuestProgram {{
    bytes: include_bytes!({program:?}),
    sha256: {digest:?},
}};
"#,
    );
    fs::write(out.join("embedded_guest.rs"), module)?;

    Ok(())
}

/// Keeps the nested Cargo output off shared checkouts and outside the outer build lock.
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

/// Requires a static executable so a guest image does not need matching host libraries.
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

        // PT_INTERP has type 3 and would make the guest depend on a dynamic loader.
        ensure!(
            u32::from_le_bytes(header.try_into()?) != 3,
            "guest init contains a dynamic interpreter"
        );
    }

    Ok(())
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
