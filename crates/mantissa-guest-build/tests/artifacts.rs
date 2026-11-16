#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::path::Path;
use std::process::Command;

use mantissa_guest_build::{Manifest, sha256};

/// Builds a small static executable so packaging checks inspect real ELF bytes.
fn fixture(directory: &Path) -> Manifest {
    let source = directory.join("identity.rs");
    fs::write(
        &source,
        format!(
            "fn main() {{ println!(\"{} {}\"); }}",
            mantissa_guest::PROTOCOL,
            "a".repeat(64)
        ),
    )
    .unwrap();
    let status = Command::new("rustc")
        .args(["-C", "target-feature=+crt-static", "-o"])
        .arg(directory.join("mantissa-guest-init"))
        .arg(source)
        .status()
        .unwrap();
    assert!(status.success());
    fs::copy(
        directory.join("mantissa-guest-init"),
        directory.join("mantissa-sandbox-init"),
    )
    .unwrap();

    let manifest = Manifest {
        architecture: std::env::consts::ARCH.into(),
        protocol: mantissa_guest::PROTOCOL.into(),
        build: "a".repeat(64),
        supervisor_sha256: sha256(&directory.join("mantissa-guest-init")).unwrap(),
        sandbox_sha256: sha256(&directory.join("mantissa-sandbox-init")).unwrap(),
    };
    save(directory, &manifest);

    manifest
}

/// Writes modified metadata so the command exercises the same checks as release CI.
fn save(directory: &Path, manifest: &Manifest) {
    fs::write(
        directory.join("manifest.json"),
        serde_json::to_vec(manifest).unwrap(),
    )
    .unwrap();
}

/// Captures packaging failures without relying on a shell or a running microVM.
fn verify(directory: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_mantissa-guest-build"))
        .arg("verify")
        .arg(directory)
        .output()
        .unwrap()
}

/// A manifest can select another guest build, but its binaries must match that identity.
#[test]
fn packaging_checks_identity_architecture_contents_and_required_executables() {
    let directory = tempfile::tempdir().unwrap();
    let manifest = fixture(directory.path());

    assert_ne!(manifest.build, mantissa_guest::BUILD);
    let output = verify(directory.path());
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let mut changed = manifest.clone();
    changed.build = "b".repeat(64);
    save(directory.path(), &changed);

    let output = verify(directory.path());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("identity mismatch"));

    changed = manifest.clone();
    changed.protocol = "unsupported".into();
    save(directory.path(), &changed);

    assert!(!verify(directory.path()).status.success());

    changed = manifest.clone();
    changed.architecture = "wrong".into();
    save(directory.path(), &changed);

    assert!(!verify(directory.path()).status.success());

    save(directory.path(), &manifest);
    let supervisor = directory.path().join("mantissa-guest-init");
    let original = fs::read(&supervisor).unwrap();
    let mut wrong_machine = original.clone();
    wrong_machine[18..20].copy_from_slice(&0u16.to_le_bytes());
    fs::write(&supervisor, wrong_machine).unwrap();
    changed = manifest.clone();
    changed.supervisor_sha256 = sha256(&supervisor).unwrap();
    save(directory.path(), &changed);

    let output = verify(directory.path());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("architecture mismatch"));

    fs::write(&supervisor, &original).unwrap();
    save(directory.path(), &manifest);
    let mut corrupted = original.clone();
    corrupted.push(1);
    fs::write(&supervisor, corrupted).unwrap();

    let output = verify(directory.path());
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("digest mismatch"));

    fs::write(&supervisor, original).unwrap();
    fs::remove_file(&supervisor).unwrap();

    assert!(!verify(directory.path()).status.success());

    fs::copy(directory.path().join("mantissa-sandbox-init"), supervisor).unwrap();
    fs::remove_file(directory.path().join("mantissa-sandbox-init")).unwrap();

    assert!(!verify(directory.path()).status.success());
}

/// Guest filesystems cannot resolve the dynamic loader used by ordinary host executables.
#[test]
fn packaging_rejects_dynamic_executables_and_truncated_headers() {
    let directory = tempfile::tempdir().unwrap();
    let source = directory.path().join("dynamic.rs");
    let executable = directory.path().join("dynamic");
    fs::write(&source, "fn main() {}").unwrap();
    let status = Command::new("rustc")
        .arg(source)
        .arg("-o")
        .arg(&executable)
        .status()
        .unwrap();
    assert!(status.success());

    let bytes = fs::read(executable).unwrap();
    assert!(mantissa_guest_build::verify_static_elf(&bytes, std::env::consts::ARCH).is_err());

    for length in [0, 5, 63, 64] {
        assert!(
            mantissa_guest_build::verify_static_elf(&bytes[..length], std::env::consts::ARCH)
                .is_err()
        );
    }
}
