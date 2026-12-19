//! Builds the compute driver for the exact kernel that will load it.

use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{Context, Result, ensure};
use mantissa_guest::nvidia::{MODULES, VERSION, files};

use crate::kernel::{download, run};

pub(super) const PACKAGES: &str = include_str!("../../../../guest/nvidia.sha256");
pub(super) const KCONFIG: &str = include_str!("../../../../guest/kernel/Kconfig.nvidia");

/// Adds the external driver's kernel dependencies without editing the shared source tree.
pub(super) fn configure(source: &Path, build: &Path) -> Result<()> {
    let kernel = fs::read_to_string(source.join("Kconfig"))?;
    fs::write(build.join("Kconfig.nvidia"), format!("{kernel}\n{KCONFIG}"))?;

    Ok(())
}

/// Extracts only checksum-verified packages. No package scripts run on the build host.
fn extract_packages(cache: &Path, destination: &Path, arch: &str) -> Result<()> {
    let (repo, suffix) = match arch {
        "aarch64" => ("sbsa", "_arm64.deb"),
        "x86_64" => ("x86_64", "_amd64.deb"),
        _ => anyhow::bail!("unsupported NVIDIA architecture"),
    };

    for line in PACKAGES.lines().filter(|line| line.ends_with(suffix)) {
        let (checksum, name) = line.split_once(' ').context("NVIDIA package checksum")?;
        ensure!(
            name.contains(&format!("_{VERSION}-")),
            "NVIDIA package version mismatch"
        );
        let url = format!(
            "https://developer.download.nvidia.com/compute/cuda/repos/ubuntu2404/{repo}/{name}"
        );
        let package = cache.join(name);
        download(&url, &package, checksum)?;
        extract_package(&package, destination).with_context(|| format!("extract {name}"))?;
    }

    Ok(())
}

/// Reads the Debian data archive directly so no installer or maintainer script runs.
fn extract_package(package: &Path, destination: &Path) -> Result<()> {
    let input = std::io::BufReader::new(fs::File::open(package)?);
    let mut archive = ar::Archive::new(input);
    while let Some(entry) = archive.next_entry() {
        let entry = entry?;
        if entry.header().identifier() != b"data.tar.xz" {
            continue;
        }

        let data = lzma_rust2::XzReader::new(entry, false);
        tar::Archive::new(data).unpack(destination)?;
        return Ok(());
    }

    anyhow::bail!("missing data.tar.xz in {}", package.display())
}

/// Builds the compute modules for this kernel and collects their matching
/// firmware and user-space libraries. The private key stays in the build tree.
pub(super) fn prepare(
    cache: &Path,
    source: &Path,
    build: &Path,
    output: &Path,
    arch: &str,
    jobs: &str,
) -> Result<()> {
    let packages = build.join("packages");
    extract_packages(cache, &packages, arch)?;
    let modules = packages.join(format!("usr/src/nvidia-{VERSION}"));
    run(Command::new("make")
        .env_remove("CARGO_MAKEFLAGS")
        .env_remove("MAKEFLAGS")
        .arg("-C")
        .arg(&modules)
        .arg(format!("SYSSRC={}", source.display()))
        .arg(format!("SYSOUT={}", build.display()))
        .arg("NV_KERNEL_MODULES=nvidia nvidia-uvm")
        .arg(jobs)
        .arg("modules"))?;

    let key = build.join("certs/signing_key.pem");
    for module in MODULES {
        run(Command::new(build.join("scripts/sign-file"))
            .arg("sha256")
            .arg(&key)
            .arg(build.join("certs/signing_key.x509"))
            .arg(modules.join(module)))?;
    }

    // The guest needs only the public key embedded in its kernel. Do not
    // retain a key that could sign other modules for the same guest.
    fs::remove_file(key)?;

    for path in files(VERSION) {
        let input = match path.as_str() {
            "nvidia/copyright" => packages.join("usr/share/doc/libnvidia-compute-580/copyright"),
            "nvidia/lib/nvidia-smi" => packages.join("usr/bin/nvidia-smi"),
            name if name.ends_with(".ko") => modules.join(name.trim_start_matches("nvidia/")),
            name if name.starts_with("nvidia/lib/") => packages
                .join(format!("usr/lib/{arch}-linux-gnu"))
                .join(name.trim_start_matches("nvidia/lib/")),
            name => packages.join(name),
        };
        let target = output.join(path);
        fs::create_dir_all(target.parent().context("driver file directory")?)?;
        fs::copy(&input, target).with_context(|| format!("package {}", input.display()))?;
    }

    Ok(())
}
