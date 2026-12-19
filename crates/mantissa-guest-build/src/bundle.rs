//! Deterministic boot payloads and OCI layouts shared by native builds and release
//! publication.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use mantissa_guest::artifact::{
    ARTIFACT_TYPE, BootConfiguration, BootIndex, BootManifest, CONFIG_MEDIA_TYPE, Component,
    Descriptor, INDEX_MEDIA_TYPE, INITRAMFS_MEDIA_TYPE, KERNEL_CONFIG_MEDIA_TYPE,
    KERNEL_MEDIA_TYPE, MANIFEST_MEDIA_TYPE, Platform, PlatformManifest, Programs, Provenance,
};
use sha2::{Digest, Sha256};

/// Packages the verified native programs and reference kernel without changing ordinary
/// host builds.
pub fn build(directory: &Path, kernel: &Path, nvidia: bool) -> Result<()> {
    let programs = Programs::load(directory)?;
    programs.verify(directory, &programs.architecture)?;
    let release = crate::release()?;
    let cache = kernel
        .parent()
        .context("reference kernel cache directory")?;
    let kernel_configuration = cache.join("build/.config");
    fs::copy(kernel, directory.join("kernel"))?;
    fs::copy(kernel_configuration, directory.join("kernel.config"))?;
    fs::write(
        directory.join("initramfs.cpio"),
        mantissa_guest::artifact::initramfs(&programs, directory, nvidia.then_some(cache))?,
    )?;

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let layout = directory.join("oci");
    fs::create_dir_all(layout.join("blobs/sha256"))?;
    let kernel = blob(
        &layout,
        &fs::read(directory.join("kernel"))?,
        KERNEL_MEDIA_TYPE,
    )?;
    let kernel_configuration = blob(
        &layout,
        &fs::read(directory.join("kernel.config"))?,
        KERNEL_CONFIG_MEDIA_TYPE,
    )?;
    let initramfs = blob(
        &layout,
        &fs::read(directory.join("initramfs.cpio"))?,
        INITRAMFS_MEDIA_TYPE,
    )?;
    let mut components = vec![
        Component {
            name: "linux".into(),
            version: release.kernel.version.clone(),
            sha256: kernel.digest.trim_start_matches("sha256:").into(),
        },
        Component {
            name: "mantissa-guest-init".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            sha256: programs.supervisor_sha256.clone(),
        },
        Component {
            name: "mantissa-sandbox-init".into(),
            version: env!("CARGO_PKG_VERSION").into(),
            sha256: programs.sandbox_sha256.clone(),
        },
    ];
    let nvidia_driver = nvidia.then(|| mantissa_guest::nvidia::VERSION.to_owned());
    if let Some(version) = &nvidia_driver {
        components.push(Component {
            name: "nvidia-driver".into(),
            version: version.clone(),
            sha256: initramfs.digest.trim_start_matches("sha256:").into(),
        });
    }

    let configuration = BootConfiguration {
        nvidia_driver,
        release: release.version,
        programs,
        kernel_version: release.kernel.version,
        kernel,
        kernel_configuration,
        initramfs,
        firecracker_versions: vec![release.firecracker.clone()],
        components,
        provenance: Provenance {
            source_repository: env!("CARGO_PKG_REPOSITORY").into(),
            source_revision: std::env::var("MANTISSA_GUEST_SOURCE_REVISION").ok(),
            dependency_lock_sha256: crate::sha256(&root.join("Cargo.lock"))?,
            tools: BTreeMap::from([
                ("rust".into(), release.tools.rust),
                ("capnp".into(), release.tools.capnp),
                ("gcc".into(), release.tools.gcc),
                ("binutils".into(), release.tools.binutils),
                ("make".into(), release.tools.make),
            ]),
        },
    };
    configuration.verify(
        directory,
        &configuration.programs.architecture,
        &release.firecracker,
    )?;
    let bytes = serde_json::to_vec(&configuration)?;
    fs::write(directory.join("boot.json"), &bytes)?;
    let config = blob(&layout, &bytes, CONFIG_MEDIA_TYPE)?;
    let manifest = BootManifest {
        schema_version: 2,
        media_type: MANIFEST_MEDIA_TYPE.into(),
        artifact_type: ARTIFACT_TYPE.into(),
        config,
        layers: vec![
            configuration.kernel,
            configuration.kernel_configuration,
            configuration.initramfs,
        ],
    };
    let descriptor = blob(
        &layout,
        &serde_json::to_vec(&manifest)?,
        MANIFEST_MEDIA_TYPE,
    )?;
    let architecture = match configuration.programs.architecture.as_str() {
        "aarch64" => "arm64",
        "x86_64" => "amd64",
        _ => anyhow::bail!("unsupported native boot architecture"),
    };
    let index = BootIndex {
        annotations: None,
        schema_version: 2,
        media_type: INDEX_MEDIA_TYPE.into(),
        artifact_type: ARTIFACT_TYPE.into(),
        manifests: vec![PlatformManifest {
            media_type: descriptor.media_type,
            digest: descriptor.digest,
            size: descriptor.size,
            platform: Platform {
                os: "linux".into(),
                architecture: architecture.into(),
            },
        }],
    };
    write_index(&layout, &index)?;

    Ok(())
}

/// Prepares both indexes for signing. Pinning the NVIDIA digest in the
/// standard index lets an administrator select the pair in one operation.
pub fn release_indexes(output: &Path, arm64: &Path, amd64: &Path) -> Result<()> {
    for directory in [arm64, amd64] {
        let standard = verify(&directory.join("guest"))?;
        let nvidia = verify(&directory.join("guest-nvidia"))?;
        ensure!(
            standard.nvidia_driver.is_none(),
            "the standard guest must not contain a GPU driver"
        );
        ensure!(
            nvidia.nvidia_driver.as_deref() == Some(mantissa_guest::nvidia::VERSION),
            "the NVIDIA guest does not contain the pinned driver"
        );

        ensure!(
            standard.release == nvidia.release
                && standard.kernel_version == nvidia.kernel_version
                && standard.provenance.source_revision == nvidia.provenance.source_revision
                && standard.provenance.dependency_lock_sha256
                    == nvidia.provenance.dependency_lock_sha256,
            "standard and NVIDIA guests must come from the same release build"
        );
        ensure!(
            standard.programs.supervisor_sha256 == nvidia.programs.supervisor_sha256
                && standard.programs.sandbox_sha256 == nvidia.programs.sandbox_sha256,
            "standard and NVIDIA guests must use the same control programs"
        );
    }

    let nvidia = index(
        &output.join("guest-nvidia"),
        &[arm64.join("guest-nvidia"), amd64.join("guest-nvidia")],
    )?;
    combine_platforms(
        &output.join("guest"),
        &[arm64.join("guest"), amd64.join("guest")],
        Some(nvidia.digest),
    )?;

    Ok(())
}

/// Combines native build outputs only when both architectures belong to the same release
/// inputs.
pub fn index(output: &Path, inputs: &[impl AsRef<Path>]) -> Result<Descriptor> {
    combine_platforms(output, inputs, None)
}

/// Writes the index once so its signed bytes include any companion digest.
fn combine_platforms(
    output: &Path,
    inputs: &[impl AsRef<Path>],
    nvidia_digest: Option<String>,
) -> Result<Descriptor> {
    ensure!(
        inputs.len() == 2,
        "boot publication requires ARM64 and AMD64 build outputs"
    );
    fs::create_dir_all(output.join("blobs/sha256"))?;
    let mut manifests = Vec::new();
    let mut architectures = BTreeSet::new();
    let mut identity = None;

    for input in inputs {
        let directory = input.as_ref();
        let configuration = verify(directory)?;
        ensure!(
            architectures.insert(configuration.programs.architecture.clone()),
            "duplicate native boot architecture"
        );
        let inputs = (
            configuration.release,
            configuration.nvidia_driver,
            configuration.programs.protocol,
            configuration.kernel_version,
            configuration.provenance.source_revision,
            configuration.provenance.dependency_lock_sha256,
            configuration.firecracker_versions,
        );
        if let Some(expected) = &identity {
            ensure!(
                *expected == inputs,
                "native boot artifacts have different release inputs"
            );
        } else {
            identity = Some(inputs);
        }

        let layout = directory.join("oci");
        let index: BootIndex = serde_json::from_slice(&fs::read(layout.join("index.json"))?)?;
        let manifest = index.select(&configuration.programs.architecture)?.clone();

        for entry in fs::read_dir(layout.join("blobs/sha256"))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name
                .to_str()
                .context("boot layout blob filename encoding")?;
            ensure!(
                crate::sha256(&entry.path())? == name,
                "boot layout blob digest mismatch"
            );
            fs::copy(entry.path(), output.join("blobs/sha256").join(name))?;
        }

        manifests.push(manifest);
    }

    ensure!(
        architectures == BTreeSet::from(["aarch64".into(), "x86_64".into()]),
        "boot release architectures are incomplete"
    );
    manifests.sort_by(|left, right| left.platform.architecture.cmp(&right.platform.architecture));
    let index = BootIndex {
        annotations: nvidia_digest
            .map(|nvidia_digest| mantissa_guest::artifact::GuestAnnotations { nvidia_digest }),
        schema_version: 2,
        media_type: INDEX_MEDIA_TYPE.into(),
        artifact_type: ARTIFACT_TYPE.into(),
        manifests,
    };

    write_index(output, &index)
}

/// Rechecks packaged bytes and descriptor agreement before native tests or publication
/// use them.
pub fn verify(directory: &Path) -> Result<BootConfiguration> {
    let configuration: BootConfiguration =
        serde_json::from_slice(&fs::read(directory.join("boot.json"))?)?;
    let release = crate::release()?;
    configuration.verify(
        directory,
        &configuration.programs.architecture,
        &release.firecracker,
    )?;
    let layout = directory.join("oci");
    let index: BootIndex = serde_json::from_slice(&fs::read(layout.join("index.json"))?)?;
    let selected = index.select(&configuration.programs.architecture)?;
    let descriptor = selected.descriptor();
    let manifest = blob_path(&layout, &descriptor)?;
    let manifest: BootManifest = serde_json::from_slice(&fs::read(manifest)?)?;
    manifest.validate(&configuration)?;
    let config = blob_path(&layout, &manifest.config)?;
    ensure!(
        fs::read(config)? == fs::read(directory.join("boot.json"))?,
        "boot configuration differs from its OCI layout"
    );

    for descriptor in &manifest.layers {
        blob_path(&layout, descriptor)?;
    }

    Ok(configuration)
}

/// Resolves only digest-named content and checks it before any publisher reads the file.
pub fn blob_path(directory: &Path, descriptor: &Descriptor) -> Result<std::path::PathBuf> {
    descriptor.validate(
        &descriptor.media_type,
        mantissa_guest::artifact::MAX_INITRAMFS_BYTES,
    )?;
    let name = descriptor
        .digest
        .strip_prefix("sha256:")
        .context("boot blob digest")?;
    let path = directory.join("blobs/sha256").join(name);
    descriptor.verify(&path)?;

    Ok(path)
}

/// Verifies every platform in a native or combined layout before local publication.
pub fn verify_layout(directory: &Path) -> Result<BootIndex> {
    verify_index(directory, &fs::read(directory.join("index.json"))?)
}

/// Checks the exact index bytes the publisher will sign against all referenced platform files.
pub(crate) fn verify_index(directory: &Path, bytes: &[u8]) -> Result<BootIndex> {
    let index: BootIndex = serde_json::from_slice(bytes)?;
    let release = crate::release()?;

    ensure!(!index.manifests.is_empty(), "boot index has no platforms");

    for platform in &index.manifests {
        let architecture = native_architecture(&platform.platform.architecture)?;
        let selected = index.select(architecture)?;
        let manifest: BootManifest =
            serde_json::from_slice(&fs::read(blob_path(directory, &selected.descriptor())?)?)?;
        let configuration: BootConfiguration =
            serde_json::from_slice(&fs::read(blob_path(directory, &manifest.config)?)?)?;
        configuration.validate(architecture, &release.firecracker)?;
        manifest.validate(&configuration)?;
        configuration.verify_payloads(
            &blob_path(directory, &configuration.kernel)?,
            &blob_path(directory, &configuration.kernel_configuration)?,
            &blob_path(directory, &configuration.initramfs)?,
            architecture,
            &release.firecracker,
        )?;
    }

    Ok(index)
}

/// Maps OCI platform names to the native architecture names expected by guest validation.
pub(crate) fn native_architecture(architecture: &str) -> Result<&'static str> {
    match architecture {
        "amd64" => Ok("x86_64"),
        "arm64" => Ok("aarch64"),
        _ => anyhow::bail!("unsupported boot architecture {architecture}"),
    }
}

/// Writes deterministic content-addressed blobs so mirroring preserves the signed index
/// identity.
fn blob(directory: &Path, bytes: &[u8], media_type: &str) -> Result<Descriptor> {
    let digest = format!("{:x}", Sha256::digest(bytes));
    fs::write(directory.join("blobs/sha256").join(&digest), bytes)?;

    Ok(Descriptor {
        media_type: media_type.into(),
        digest: format!("sha256:{digest}"),
        size: bytes.len() as u64,
    })
}

/// Records the OCI layout entry point and its immutable reference without publishing
/// anything.
fn write_index(directory: &Path, index: &BootIndex) -> Result<Descriptor> {
    let bytes = serde_json::to_vec(index)?;
    fs::write(directory.join("index.json"), &bytes)?;
    fs::write(
        directory.join("oci-layout"),
        b"{\"imageLayoutVersion\":\"1.0.0\"}",
    )?;
    let descriptor = blob(directory, &bytes, INDEX_MEDIA_TYPE)?;
    fs::write(directory.join("index-digest"), &descriptor.digest)?;

    Ok(descriptor)
}
