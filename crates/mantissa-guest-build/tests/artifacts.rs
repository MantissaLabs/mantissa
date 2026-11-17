#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use mantissa_guest::artifact::Programs;
use mantissa_guest_build::sha256;

// ELF64 places its machine identifier after the magic, class, ABI, and type fields.
const ELF_MACHINE_FIELD: std::ops::Range<usize> = 18..20;
const ELF64_HEADER_BYTES: usize = 64;
const ELF_MACHINE_NONE: u16 = 0;
const ELF_MACHINE_X86_64: u16 = 62;
const ELF_MACHINE_AARCH64: u16 = 183;

// The uncompressed ARM64 Linux Image header identifies itself at bytes 56 through 59.
const ARM64_IMAGE_HEADER_BYTES: usize = 64;
const ARM64_IMAGE_MAGIC_FIELD: std::ops::Range<usize> = 56..60;
const ARM64_IMAGE_MAGIC: &[u8; 4] = b"ARM\x64";

// A newc header contains six magic bytes and thirteen eight-digit hexadecimal fields.
const NEWC_HEADER_BYTES: usize = 110;

/// Builds a small static executable so packaging checks inspect real ELF bytes.
fn fixture(directory: &Path) -> Programs {
    fixture_for_architecture(directory, std::env::consts::ARCH)
}

/// Foreign machine headers are format fixtures, while KVM tests use real native builds.
fn fixture_for_architecture(directory: &Path, architecture: &str) -> Programs {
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
        sandbox_sha256: sha256(&directory.join("mantissa-sandbox-init")).unwrap(),
    };
    save(directory, &manifest);

    let kernel = directory.join("kernel-source/kernel");
    fs::create_dir_all(kernel.parent().unwrap().join("build")).unwrap();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let common = fs::read_to_string(root.join("guest/kernel/common.config")).unwrap();
    let architecture_configuration =
        fs::read_to_string(root.join(format!("guest/kernel/{architecture}.config"))).unwrap();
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

    mantissa_guest_build::bundle::build(directory, &kernel).unwrap();

    manifest
}

/// Writes modified metadata so the command exercises the explicit guest build checks.
fn save(directory: &Path, manifest: &Programs) {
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

/// Reports the expected rejection and the actual command diagnostic together, so a
/// failed packaging case does not hide behind an exit-status assertion.
fn assert_verification_rejected(directory: &Path, expected: &str) {
    let output = verify(directory);
    let diagnostic = String::from_utf8_lossy(&output.stderr);

    assert!(!output.status.success(), "packaging accepted {expected}");
    assert!(
        diagnostic.contains(expected),
        "expected {expected:?}, received: {diagnostic}"
    );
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

    assert_verification_rejected(directory.path(), "identity mismatch");

    changed = manifest.clone();
    changed.protocol = "unsupported".into();
    save(directory.path(), &changed);

    assert_verification_rejected(directory.path(), "unsupported guest protocol");

    changed = manifest.clone();
    changed.architecture = "wrong".into();
    save(directory.path(), &changed);

    assert_verification_rejected(directory.path(), "architecture mismatch");

    save(directory.path(), &manifest);
    let supervisor = directory.path().join("mantissa-guest-init");
    let original = fs::read(&supervisor).unwrap();
    let mut wrong_machine = original.clone();
    wrong_machine[ELF_MACHINE_FIELD].copy_from_slice(&ELF_MACHINE_NONE.to_le_bytes());
    fs::write(&supervisor, wrong_machine).unwrap();
    changed = manifest.clone();
    changed.supervisor_sha256 = sha256(&supervisor).unwrap();
    save(directory.path(), &changed);

    assert_verification_rejected(directory.path(), "architecture mismatch");

    fs::write(&supervisor, &original).unwrap();
    save(directory.path(), &manifest);
    let mut corrupted = original.clone();
    corrupted.push(1);
    fs::write(&supervisor, corrupted).unwrap();

    assert_verification_rejected(directory.path(), "digest mismatch");

    fs::write(&supervisor, original).unwrap();
    fs::remove_file(&supervisor).unwrap();

    assert!(
        !verify(directory.path()).status.success(),
        "packaging accepted a missing guest supervisor"
    );

    fs::copy(directory.path().join("mantissa-sandbox-init"), supervisor).unwrap();
    fs::remove_file(directory.path().join("mantissa-sandbox-init")).unwrap();

    assert!(
        !verify(directory.path()).status.success(),
        "packaging accepted a missing sandbox helper"
    );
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
    assert!(
        status.success(),
        "compile dynamically linked packaging fixture"
    );

    let bytes = fs::read(executable).unwrap();
    assert!(
        mantissa_guest_build::verify_static_elf(&bytes, std::env::consts::ARCH).is_err(),
        "packaging accepted a dynamically linked guest executable"
    );

    for (case, length) in [
        ("empty executable", 0),
        ("incomplete ELF identification", 5),
        ("incomplete ELF64 header", ELF64_HEADER_BYTES - 1),
        ("missing ELF program headers", ELF64_HEADER_BYTES),
    ] {
        assert!(
            mantissa_guest_build::verify_static_elf(&bytes[..length], std::env::consts::ARCH)
                .is_err(),
            "accepted {case} ({length} bytes)"
        );
    }
}

/// Packaging binds native files, OCI descriptors, and the allowed guest contract
/// together.
#[test]
fn boot_bundle_rejects_changed_payloads_and_unsupported_contracts() {
    use mantissa_guest::artifact::{BootIndex, BootManifest};

    let directory = tempfile::tempdir().unwrap();
    let programs = fixture(directory.path());
    let configuration = mantissa_guest_build::bundle::verify(directory.path()).unwrap();
    let firecracker = mantissa_guest_build::release().unwrap().firecracker;
    let architecture = std::env::consts::ARCH;

    assert!(configuration.validate(architecture, "unsupported").is_err());
    assert!(configuration.validate("unsupported", &firecracker).is_err());

    let mut changed = configuration.clone();
    changed.programs.protocol = "unsupported".into();

    assert!(changed.validate(architecture, &firecracker).is_err());

    changed = configuration.clone();
    changed.components.pop();

    assert!(changed.validate(architecture, &firecracker).is_err());

    let archive = fs::read(directory.path().join("initramfs.cpio")).unwrap();
    let expected_archive =
        mantissa_guest::artifact::initramfs(&programs, directory.path()).unwrap();

    assert!(
        archive == expected_archive,
        "bundled initramfs differs from the archive generated from verified programs"
    );

    for name in ["kernel", "kernel.config", "initramfs.cpio"] {
        let path = directory.path().join(name);
        let original = fs::read(&path).unwrap();
        let mut altered = original.clone();
        altered[0] ^= 1;
        fs::write(&path, altered).unwrap();

        assert!(
            mantissa_guest_build::bundle::verify(directory.path()).is_err(),
            "accepted changed {name} bytes"
        );

        fs::write(path, original).unwrap();
    }

    let layout = directory.path().join("oci");
    let mut index: BootIndex =
        serde_json::from_slice(&fs::read(layout.join("index.json")).unwrap()).unwrap();
    let selected = index.select(architecture).unwrap();
    let manifest_path =
        mantissa_guest_build::bundle::blob_path(&layout, &selected.descriptor()).unwrap();
    let mut manifest: BootManifest =
        serde_json::from_slice(&fs::read(manifest_path).unwrap()).unwrap();
    manifest.layers.swap(0, 1);

    manifest
        .validate(&configuration)
        .expect("descriptor order does not change the boot payloads");

    manifest.layers[0] = manifest.layers[1].clone();

    assert!(
        manifest.validate(&configuration).is_err(),
        "duplicate boot payload was accepted"
    );

    index.manifests.push(index.manifests[0].clone());

    assert!(
        index.select(architecture).is_err(),
        "duplicate architecture was accepted"
    );
}

/// Replaces one entry's metadata while retaining its payload and all other entries.
/// The CPIO reader and writer locate boundaries and handle filename padding.
fn replace_initramfs_entry(archive: &[u8], name: &str, replacement: cpio::NewcBuilder) -> Vec<u8> {
    use std::io::{Read, Write};

    let mut input = Cursor::new(archive);

    loop {
        let entry_start = input.position() as usize;
        let mut reader = cpio::NewcReader::new(input).unwrap();
        assert!(
            !reader.entry().is_trailer(),
            "missing fixture archive entry {name}"
        );

        if reader.entry().name() == name {
            let mut payload = Vec::new();
            reader.read_to_end(&mut payload).unwrap();
            let remaining_offset = reader.finish().unwrap().position() as usize;
            let mut writer = replacement.write(Vec::new(), payload.len().try_into().unwrap());
            writer.write_all(&payload).unwrap();
            let replacement = writer.finish().unwrap();
            let mut changed = archive[..entry_start].to_vec();
            changed.extend(replacement);
            changed.extend_from_slice(&archive[remaining_offset..]);

            return changed;
        }

        input = reader.finish().unwrap();
    }
}

/// Even signed bytes must contain only the control files allowed by the initramfs
/// contract.
#[test]
fn initramfs_rejects_extra_files_wrong_permissions_and_truncation() {
    let directory = tempfile::tempdir().unwrap();
    let programs = fixture(directory.path());
    let original = fs::read(directory.path().join("initramfs.cpio")).unwrap();

    let mut altered = original.clone();
    altered.extend_from_slice(b"unexpected trailing archive");

    assert!(
        mantissa_guest::artifact::verify_initramfs(&altered, &programs).is_err(),
        "accepted trailing data after the initramfs trailer"
    );

    let unexpected_directory = cpio::NewcBuilder::new("unexpected-directory")
        .mode(u32::from(cpio::newc::ModeFileType::Directory) | 0o755)
        .nlink(2);
    let altered = replace_initramfs_entry(&original, "dev", unexpected_directory);

    assert!(
        mantissa_guest::artifact::verify_initramfs(&altered, &programs).is_err(),
        "accepted an unexpected initramfs directory"
    );

    let writable_directory = cpio::NewcBuilder::new("dev")
        .mode(u32::from(cpio::newc::ModeFileType::Directory) | 0o777)
        .nlink(2);
    let altered = replace_initramfs_entry(&original, "dev", writable_directory);

    assert!(
        mantissa_guest::artifact::verify_initramfs(&altered, &programs).is_err(),
        "accepted a world-writable initramfs directory"
    );

    let unexpected_executable = cpio::NewcBuilder::new("unexpected-executable")
        .mode(u32::from(cpio::newc::ModeFileType::Regular) | 0o555);
    let altered =
        replace_initramfs_entry(&original, "mantissa-sandbox-init", unexpected_executable);

    assert!(
        mantissa_guest::artifact::verify_initramfs(&altered, &programs).is_err(),
        "accepted an unexpected initramfs executable"
    );

    for (case, length) in [
        ("empty archive", 0),
        ("incomplete newc header", NEWC_HEADER_BYTES - 1),
        ("incomplete executable", original.len() / 2),
        ("incomplete archive trailer", original.len() - 1),
    ] {
        assert!(
            mantissa_guest::artifact::verify_initramfs(&original[..length], &programs).is_err(),
            "accepted {case} ({length} bytes)"
        );
    }
}

/// Combining platforms and copying their exact blobs preserves the index identity across
/// mirrors.
#[test]
fn boot_index_binds_both_architectures_and_survives_an_exact_layout_copy() {
    let directory = tempfile::tempdir().unwrap();
    let arm64 = directory.path().join("arm64");
    let amd64 = directory.path().join("amd64");
    fs::create_dir_all(&arm64).unwrap();
    fs::create_dir_all(&amd64).unwrap();
    fixture_for_architecture(&arm64, "aarch64");
    fixture_for_architecture(&amd64, "x86_64");
    let layout = directory.path().join("layout");
    let descriptor = mantissa_guest_build::bundle::index(&layout, &[&arm64, &amd64]).unwrap();
    let index = mantissa_guest_build::bundle::verify_layout(&layout).unwrap();

    assert_eq!(
        index.select("aarch64").unwrap().platform.architecture,
        "arm64"
    );
    assert_eq!(
        index.select("x86_64").unwrap().platform.architecture,
        "amd64"
    );
    descriptor.verify(&layout.join("index.json")).unwrap();

    let mirror = directory.path().join("mirror");
    fs::create_dir_all(mirror.join("blobs/sha256")).unwrap();
    fs::copy(layout.join("index.json"), mirror.join("index.json")).unwrap();

    for entry in fs::read_dir(layout.join("blobs/sha256")).unwrap() {
        let entry = entry.unwrap();
        fs::copy(
            entry.path(),
            mirror.join("blobs/sha256").join(entry.file_name()),
        )
        .unwrap();
    }

    descriptor.verify(&mirror.join("index.json")).unwrap();
    mantissa_guest_build::bundle::verify_layout(&mirror).unwrap();

    let incomplete = directory.path().join("incomplete");
    assert!(
        mantissa_guest_build::bundle::index(&incomplete, &[&arm64, &arm64]).is_err(),
        "combined layout accepted a duplicate ARM64 architecture"
    );

    let amd64_manifest = index.select("x86_64").unwrap().descriptor();
    let amd64_manifest_path =
        mantissa_guest_build::bundle::blob_path(&mirror, &amd64_manifest).unwrap();
    fs::remove_file(amd64_manifest_path).unwrap();

    assert!(
        mantissa_guest_build::bundle::verify_layout(&mirror).is_err(),
        "mirror accepted a missing AMD64 manifest"
    );
}
