#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use mantissa_guest::artifact::Programs;
use mantissa_guest_build::sha256;

#[path = "../../../tests/common/guest_release_build.rs"]
mod guest_release_build;
use guest_release_build::fixture_for_architecture;

#[cfg(feature = "registry")]
#[path = "../../../tests/common/guest_signer.rs"]
mod guest_signer;
#[cfg(feature = "registry")]
use guest_signer::GuestSigner;

// ELF64 places its machine identifier after the magic, class, ABI, and type fields.
const ELF_MACHINE_FIELD: std::ops::Range<usize> = 18..20;
const ELF64_HEADER_BYTES: usize = 64;
const ELF_MACHINE_NONE: u16 = 0;

// A newc header contains six magic bytes and thirteen eight-digit hexadecimal fields.
const NEWC_HEADER_BYTES: usize = 110;

/// Builds a small static executable so packaging checks inspect real ELF bytes.
fn fixture(directory: &Path) -> Programs {
    fixture_for_architecture(directory, std::env::consts::ARCH)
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
        mantissa_guest::artifact::initramfs(&programs, directory.path(), None).unwrap();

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

#[cfg(feature = "registry")]
struct SignedReleaseFixture {
    layout: std::path::PathBuf,
    index: mantissa_guest::artifact::Descriptor,
    signer: GuestSigner,
}

/// Builds a two-platform release and a temporary signer for publisher and archive tests.
#[cfg(feature = "registry")]
fn signed_release_fixture(directory: &Path) -> anyhow::Result<SignedReleaseFixture> {
    let arm64 = directory.join("arm64");
    let amd64 = directory.join("amd64");
    fs::create_dir(&arm64)?;
    fs::create_dir(&amd64)?;
    fixture_for_architecture(&arm64, "aarch64");
    fixture_for_architecture(&amd64, "x86_64");
    let layout = directory.join("layout");
    let index = mantissa_guest_build::bundle::index(&layout, &[&arm64, &amd64])?;

    Ok(SignedReleaseFixture {
        layout,
        index,
        signer: GuestSigner::create(directory)?,
    })
}

/// Reads each archived blob by name so tests can compare it with its registry digest.
#[cfg(feature = "registry")]
fn archive_members(
    archive: &Path,
) -> anyhow::Result<std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>> {
    use std::collections::BTreeMap;
    use std::io::Read;

    let mut members = BTreeMap::new();
    let mut archive = tar::Archive::new(fs::File::open(archive)?);
    for entry in archive.entries()? {
        let mut entry = entry?;
        let path = entry.path()?.into_owned();
        let mut bytes = Vec::new();
        entry.read_to_end(&mut bytes)?;
        assert!(
            members.insert(path, bytes).is_none(),
            "duplicate archive entry"
        );
    }

    Ok(members)
}

/// Opens the actual archive to check that its signed release remains an unchanged OCI blob.
#[cfg(feature = "registry")]
#[test]
fn offline_archive_names_the_guest_and_keeps_its_signature_with_the_index() -> anyhow::Result<()> {
    use oci_client::manifest::{OciImageIndex, OciImageManifest};
    use sigstore_crypto::SigningScheme;
    use sigstore_types::bundle::SignatureContent;
    use sigstore_types::{Bundle, DerPublicKey};

    let directory = tempfile::tempdir()?;
    let release = signed_release_fixture(directory.path())?;
    let index_bytes = fs::read(release.layout.join("index.json"))?;
    let destination = directory.path().join("guest.oci.tar");
    let digest = mantissa_guest_build::registry::write_signed_archive(
        &release.layout,
        &destination,
        &release.signer.signing_key,
        &release.signer.verification_key,
    )?;
    assert_eq!(digest, release.index.digest);

    let unpacked = directory.path().join("native-guest");
    mantissa_guest_build::registry::unpack_signed_archive(
        &destination,
        &unpacked,
        &release.signer.verification_key,
    )?;
    let configuration = mantissa_guest_build::bundle::verify(&unpacked)?;
    assert_eq!(configuration.programs.architecture, std::env::consts::ARCH);
    assert_eq!(fs::read(unpacked.join("index.json"))?, index_bytes);

    let other = tempfile::tempdir()?;
    let wrong_key = GuestSigner::create(other.path())?.verification_key;
    let rejected = directory.path().join("rejected-guest");
    assert!(
        mantissa_guest_build::registry::unpack_signed_archive(&destination, &rejected, &wrong_key)
            .is_err(),
        "an unrelated public key must not authorize the archive"
    );
    assert!(!rejected.exists(), "failed verification left boot files");

    let members = archive_members(&destination)?;
    let root: OciImageIndex = serde_json::from_slice(&members[Path::new("index.json")])?;
    let [guest, signature] = root.manifests.as_slice() else {
        panic!("expected one guest and one signature in the archive index");
    };
    let annotations = guest.annotations.as_ref().expect("the guest has a name");
    assert_eq!(annotations["org.opencontainers.image.ref.name"], "guest");
    assert_eq!(guest.digest, digest);

    let get_blob = |digest: &str| {
        let name = digest.strip_prefix("sha256:").expect("SHA-256 digest");
        &members[Path::new("blobs/sha256").join(name).as_path()]
    };
    assert_eq!(get_blob(&guest.digest), &index_bytes);
    let artifact: OciImageManifest = serde_json::from_slice(get_blob(&signature.digest))?;
    let subject = artifact.subject.expect("signature identifies its subject");
    assert_eq!(subject.digest, guest.digest);
    assert_eq!(subject.size, guest.size);

    let [layer] = artifact.layers.as_slice() else {
        panic!("expected one signature bundle");
    };
    let bundle = Bundle::from_json(std::str::from_utf8(get_blob(&layer.digest))?)?;
    let SignatureContent::MessageSignature(signature) = bundle.content else {
        panic!("expected a signature over the complete index");
    };
    let public_key = fs::read_to_string(release.signer.verification_key)?;
    sigstore_crypto::verify_signature(
        &DerPublicKey::from_pem(&public_key)?,
        &index_bytes,
        &signature.signature,
        SigningScheme::MlDsa65,
    )?;

    Ok(())
}

/// Publishes through Mantissa's authenticated OCI listener and checks the final tag and referrers.
#[cfg(feature = "registry")]
#[test]
fn publisher_exposes_the_signed_release_through_the_mantissa_registry() -> anyhow::Result<()> {
    use mantissa_guest_build::registry::{Settings, fetch, publish};
    use mantissa_registry::{
        Action, BoundRegistry, ContentStore, GrantSpec, Limits, ListenerConfig, ManifestReference,
        RegistryAuth,
    };

    let directory = tempfile::tempdir()?;
    let release = signed_release_fixture(directory.path())?;
    let archive = directory.path().join("guest.oci.tar");
    mantissa_guest_build::registry::write_signed_archive(
        &release.layout,
        &archive,
        &release.signer.signing_key,
        &release.signer.verification_key,
    )?;

    // A publisher needs only the public key and the finished archive.
    fs::remove_file(&release.signer.signing_key)?;
    let members = archive_members(&archive)?;
    let root: oci_client::manifest::OciImageIndex =
        serde_json::from_slice(&members[Path::new("index.json")])?;
    let [_, signature] = root.manifests.as_slice() else {
        panic!("expected one guest and its signature");
    };

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    runtime.block_on(async {
        let view = "guest-release-test";
        let repository = "test/guest";
        let store = ContentStore::open(directory.path().join("registry"), Limits::default())?;
        let (_, password) = store.create_grant(
            view,
            GrantSpec {
                repositories: [repository.to_owned()].into(),
                actions: [Action::Pull, Action::Push].into(),
                expires_at: u64::MAX,
            },
        )?;
        let listener = BoundRegistry::bind(
            ListenerConfig {
                bind: "127.0.0.1:0".parse()?,
                ..ListenerConfig::default()
            },
            &store,
        )
        .await?;
        let issuer = uuid::Uuid::from_u128(1);
        let issuer_key = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let public_key = issuer_key.verifying_key().to_bytes();
        let auth = RegistryAuth::new(
            store.clone(),
            listener.origin().to_owned(),
            issuer,
            &issuer_key,
            move || view.to_owned(),
            move |member| (member == issuer).then_some(public_key),
        )?;
        let settings = Settings {
            registry: listener.local_addr()?.to_string(),
            certificate_authority: listener.ca_certificate().map(Path::to_owned),
            username: Some("mantissa".to_owned()),
            password: Some(password.to_string()),
            verification_key: release.signer.verification_key,
        };
        let server = tokio::spawn(listener.serve(store.clone(), auth));

        let destination = format!("{}/{repository}:v1", settings.registry);
        let published = publish(&archive, &destination, &settings).await?;
        let expected = format!(
            "{}/{repository}@{}",
            settings.registry, release.index.digest
        );
        assert_eq!(published, expected);

        let (tagged, _, _) = store
            .manifest_info(repository, ManifestReference::Tag("v1"))?
            .expect("verified release tag exists");
        assert_eq!(tagged.to_string(), release.index.digest);

        let attachments = store.referrers(repository, tagged, None, None, 2)?;
        let [published_signature] = attachments.entries.as_slice() else {
            panic!("expected exactly one signature on the published guest");
        };
        assert_eq!(published_signature.digest.to_string(), signature.digest);

        let fallback = release.index.digest.replace(':', "-");
        assert!(
            store
                .manifest_info(repository, ManifestReference::Tag(&fallback))?
                .is_none(),
            "a registry that lists signatures directly needs no fallback tag"
        );

        fetch(&published, &directory.path().join("download"), &settings).await?;

        // Denying reads lets the publisher upload all blobs but prevents destination verification.
        let unverified = "test/unverified";
        let (_, push_only_password) = store.create_grant(
            view,
            GrantSpec {
                repositories: [unverified.to_owned()].into(),
                actions: [Action::Push].into(),
                expires_at: u64::MAX,
            },
        )?;
        let push_only = Settings {
            password: Some(push_only_password.to_string()),
            ..settings
        };
        let destination = format!("{}/{unverified}:v1", push_only.registry);
        assert!(publish(&archive, &destination, &push_only).await.is_err());

        let digest = ManifestReference::Digest(release.index.digest.parse()?);
        assert!(
            store.manifest_info(unverified, digest)?.is_some(),
            "the publisher uploaded the index before verification failed"
        );
        assert!(
            store
                .manifest_info(unverified, ManifestReference::Tag("v1"))?
                .is_none(),
            "failed verification must leave the release tag unpublished"
        );

        server.abort();
        Ok(())
    })
}

/// Sandboxed GPU workloads require the NVIDIA variant and an explicit
/// supervisor capability in the signed guest metadata.
#[test]
fn sandboxed_gpu_access_requires_driver_and_supervisor_support() -> anyhow::Result<()> {
    use mantissa_guest::artifact::BootConfiguration;
    use mantissa_guest_build::bundle;

    let directory = tempfile::tempdir()?;
    let standard = directory.path().join("guest");
    let nvidia = directory.path().join("guest-nvidia");
    fs::create_dir(&standard)?;
    fixture(&standard);
    guest_release_build::nvidia_fixture(&standard, &nvidia)?;

    assert!(
        bundle::verify(&standard)?.require_gpu_sandbox().is_err(),
        "accepted a guest without the NVIDIA driver"
    );
    let guest = bundle::verify(&nvidia)?;
    guest.require_gpu_sandbox()?;

    let mut metadata = serde_json::to_value(&guest)?;
    metadata["programs"]
        .as_object_mut()
        .unwrap()
        .remove("sandbox_gpu");
    let older: BootConfiguration = serde_json::from_value(metadata)?;
    assert!(
        older.require_gpu_sandbox().is_err(),
        "accepted a supervisor that cannot grant sandboxed GPU access"
    );

    Ok(())
}

/// The standard kernel stays module-free and a GPU guest must ship both signed
/// modules, matching firmware and compute libraries.
#[test]
fn nvidia_guest_requires_the_complete_driver_and_restrictive_kernel() -> anyhow::Result<()> {
    use mantissa_guest::artifact::verify_kernel_configuration;
    use mantissa_guest_build::bundle;

    let directory = tempfile::tempdir()?;
    let standard = directory.path().join("guest");
    let nvidia = directory.path().join("guest-nvidia");
    fs::create_dir(&standard)?;
    fixture(&standard);
    guest_release_build::nvidia_fixture(&standard, &nvidia)?;

    let guest = bundle::verify(&nvidia)?;
    assert_eq!(
        guest.nvidia_driver.as_deref(),
        Some(mantissa_guest::nvidia::VERSION)
    );
    let config = fs::read_to_string(nvidia.join("kernel.config"))?;
    let architecture = &guest.programs.architecture;
    assert!(
        verify_kernel_configuration(&config, architecture, false).is_err(),
        "standard guest accepted modules"
    );

    let unrestricted = config.replace("CONFIG_MODULE_SIG_FORCE=y", "CONFIG_MODULE_SIG_FORCE=n");
    assert!(
        verify_kernel_configuration(&unrestricted, architecture, true).is_err(),
        "NVIDIA guest allowed unsigned modules"
    );

    let cache = nvidia.join("kernel-source");
    let module = cache.join("nvidia/nvidia-uvm.ko");
    let signed = fs::read(&module)?;
    fs::write(&module, "unsigned NVIDIA guest module")?;
    assert!(
        bundle::build(&nvidia, &cache.join("kernel"), true).is_err(),
        "accepted an unsigned UVM module"
    );

    fs::write(module, signed)?;
    fs::remove_file(cache.join("nvidia/lib/libcuda.so.1"))?;
    assert!(
        mantissa_guest::artifact::initramfs(&guest.programs, &nvidia, Some(&cache)).is_err(),
        "accepted a driver without CUDA"
    );

    Ok(())
}
