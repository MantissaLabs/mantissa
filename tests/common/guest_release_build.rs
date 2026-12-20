#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use mantissa_guest::artifact::Programs;
use mantissa_guest_build::sha256;

// The ELF64 machine field identifies the architecture before payload validation.
const ELF_MACHINE_FIELD: std::ops::Range<usize> = 18..20;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_MACHINE_AARCH64: u16 = 183;

// An uncompressed ARM64 Linux Image carries its magic after the initial header fields.
const ARM64_IMAGE_HEADER_BYTES: usize = 64;
const ARM64_IMAGE_MAGIC_FIELD: std::ops::Range<usize> = 56..60;
const ARM64_IMAGE_MAGIC: &[u8; 4] = b"ARM\x64";

/// Builds small guest files to test packaging on one host. For the other
/// architecture, the test rewrites the binary's ELF architecture field.
pub fn fixture_for_architecture(directory: &Path, architecture: &str) -> Programs {
    let source = directory.join("identity.rs");
    let protocol = mantissa_guest::PROTOCOL;
    let build = "a".repeat(64);
    fs::write(
        &source,
        format!(
            r#"
fn main() {{
    println!("{protocol} {build}");
}}
"#,
        ),
    )
    .unwrap();
    let status = Command::new("rustc")
        .args(["-C", "target-feature=+crt-static", "-o"])
        .arg(directory.join("mantissa-guest-init"))
        .arg(source)
        .status()
        .unwrap();
    assert!(status.success(), "compile static packaging fixture");

    if architecture != std::env::consts::ARCH {
        let path = directory.join("mantissa-guest-init");
        let mut bytes = fs::read(&path).unwrap();
        let machine = match architecture {
            "aarch64" => ELF_MACHINE_AARCH64,
            "x86_64" => ELF_MACHINE_X86_64,
            _ => panic!("unsupported packaging fixture architecture: {architecture}"),
        };
        bytes[ELF_MACHINE_FIELD].copy_from_slice(&machine.to_le_bytes());
        fs::write(path, bytes).unwrap();
    }

    fs::copy(
        directory.join("mantissa-guest-init"),
        directory.join("mantissa-sandbox-init"),
    )
    .unwrap();

    let manifest = Programs {
        architecture: architecture.into(),
        protocol: mantissa_guest::PROTOCOL.into(),
        build: "a".repeat(64),
        supervisor_sha256: sha256(&directory.join("mantissa-guest-init")).unwrap(),
        sandbox_session: true,
        sandbox_gpu: true,
        sandbox_sha256: sha256(&directory.join("mantissa-sandbox-init")).unwrap(),
    };
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();

    let kernel = directory.join("kernel-source/kernel");
    fs::create_dir_all(kernel.parent().unwrap().join("build")).unwrap();
    let common = include_str!("../../guest/kernel/common.config");
    let architecture_configuration = match architecture {
        "aarch64" => include_str!("../../guest/kernel/aarch64.config"),
        "x86_64" => include_str!("../../guest/kernel/x86_64.config"),
        _ => panic!("unsupported packaging fixture architecture: {architecture}"),
    };
    fs::write(
        kernel.parent().unwrap().join("build/.config"),
        format!("{common}\n{architecture_configuration}"),
    )
    .unwrap();

    if architecture == "aarch64" {
        let mut image = [0; ARM64_IMAGE_HEADER_BYTES];
        image[ARM64_IMAGE_MAGIC_FIELD].copy_from_slice(ARM64_IMAGE_MAGIC);
        fs::write(&kernel, image).unwrap();
    } else {
        fs::copy(directory.join("mantissa-guest-init"), &kernel).unwrap();
    }

    mantissa_guest_build::bundle::build(directory, &kernel, false).unwrap();

    manifest
}

/// Supplies the files and kernel settings for an NVIDIA packaging fixture.
/// Only a real guest kernel can authenticate a module signature at boot.
pub fn nvidia_fixture(standard: &Path, output: &Path) -> anyhow::Result<()> {
    use mantissa_guest::nvidia::{VERSION, files};

    let cache = output.join("kernel-source");
    fs::create_dir_all(cache.join("build"))?;
    for name in [
        "manifest.json",
        "mantissa-guest-init",
        "mantissa-sandbox-init",
    ] {
        fs::copy(standard.join(name), output.join(name))?;
    }

    let kernel = cache.join("kernel");
    fs::copy(standard.join("kernel"), &kernel)?;
    let base = fs::read_to_string(standard.join("kernel.config"))?;
    let driver_config = include_str!("../../guest/kernel/nvidia.config");
    fs::write(
        cache.join("build/.config"),
        format!("{base}\n{driver_config}\nCONFIG_MMU_NOTIFIER=y\nCONFIG_PCI_ATS=y\n"),
    )?;

    for name in files(VERSION) {
        let path = cache.join(&name);
        fs::create_dir_all(path.parent().unwrap())?;
        let contents = if name.ends_with(".ko") {
            "test module~Module signature appended~\n"
        } else {
            "test driver"
        };
        fs::write(path, contents)?;
    }

    mantissa_guest_build::bundle::build(output, &kernel, true)
}
