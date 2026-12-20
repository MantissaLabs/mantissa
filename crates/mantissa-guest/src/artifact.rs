//! Boot artifact metadata and byte verification shared by nodes, explicit builders, and
//! guest tests.

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod initramfs;
mod layout;

pub use initramfs::{initramfs, verify_initramfs};
pub use layout::{
    BootIndex, BootManifest, GuestAnnotations, INDEX_MEDIA_TYPE, MANIFEST_MEDIA_TYPE, Platform,
    PlatformManifest,
};

pub const ARTIFACT_TYPE: &str = "application/vnd.mantissa.boot.v1";
pub const CONFIG_MEDIA_TYPE: &str = "application/vnd.mantissa.boot.config.v1+json";
pub const KERNEL_MEDIA_TYPE: &str = "application/vnd.mantissa.boot.kernel.v1";
pub const INITRAMFS_MEDIA_TYPE: &str = "application/vnd.mantissa.boot.initramfs.v1.cpio";
pub const KERNEL_CONFIG_MEDIA_TYPE: &str = "application/vnd.mantissa.boot.kernel.config.v1+text";
pub const MAX_KERNEL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_STANDARD_INITRAMFS_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_INITRAMFS_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_PROGRAM_BYTES: u64 = 32 * 1024 * 1024;

/// Content identity is shared by OCI descriptors and the signed boot configuration.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Descriptor {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
}

impl Descriptor {
    /// Rejects unsupported content and sizes before a node allocates space or downloads a
    /// blob.
    pub fn validate(&self, media_type: &str, maximum: u64) -> Result<()> {
        ensure!(
            self.media_type == media_type,
            "unsupported boot content media type"
        );
        ensure!(
            self.size > 0 && self.size <= maximum,
            "boot content size limit"
        );
        let digest = self
            .digest
            .strip_prefix("sha256:")
            .context("boot content digest algorithm")?;
        ensure!(valid_hash(digest), "invalid boot content digest");

        Ok(())
    }

    /// Binds downloaded or locally built bytes to the exact descriptor covered by the
    /// boot index.
    pub fn verify(&self, path: &Path) -> Result<()> {
        ensure!(
            fs::metadata(path)?.len() == self.size,
            "boot content size mismatch"
        );
        ensure!(
            format!("sha256:{}", sha256(path)?) == self.digest,
            "boot content digest mismatch"
        );

        Ok(())
    }
}

/// Release inventory names the kernel and both trusted executables contained in the boot
/// artifact.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub sha256: String,
}

/// Reproducible inputs identify guest source, dependency resolution, and native build
/// tools.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub source_repository: String,
    pub source_revision: Option<String>,
    pub dependency_lock_sha256: String,
    pub tools: BTreeMap<String, String>,
}

/// Authenticated metadata keeps the supervisor, kernel, and initramfs selected as one
/// boot artifact.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct BootConfiguration {
    pub release: String,
    pub programs: Programs,
    pub nvidia_driver: Option<String>,
    pub kernel_version: String,
    pub kernel: Descriptor,
    pub kernel_configuration: Descriptor,
    pub initramfs: Descriptor,
    pub firecracker_versions: Vec<String>,
    pub components: Vec<Component>,
    pub provenance: Provenance,
}

impl BootConfiguration {
    /// Requires both the driver and a supervisor that grants sandboxed
    /// processes access to the cards assigned to this VM.
    pub fn require_gpu_sandbox(&self) -> Result<()> {
        ensure!(
            self.nvidia_driver.is_some() && self.programs.sandbox_gpu,
            "select an NVIDIA guest release with sandboxed GPU support"
        );

        Ok(())
    }

    /// Checks the artifact contract before nodes fetch its bounded kernel and initramfs
    /// blobs.
    pub fn validate(&self, architecture: &str, firecracker: &str) -> Result<()> {
        self.programs.validate(architecture)?;
        self.kernel.validate(KERNEL_MEDIA_TYPE, MAX_KERNEL_BYTES)?;
        self.kernel_configuration
            .validate(KERNEL_CONFIG_MEDIA_TYPE, 64 * 1024)?;

        let maximum = if let Some(version) = &self.nvidia_driver {
            ensure!(
                version.len() <= 32 && version.split('.').count() == 3
                    && version.split('.').all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit())),
                "invalid NVIDIA driver version"
            );
            MAX_INITRAMFS_BYTES
        } else {
            MAX_STANDARD_INITRAMFS_BYTES
        };
        self.initramfs.validate(INITRAMFS_MEDIA_TYPE, maximum)?;

        ensure!(
            !self.release.is_empty()
                && self.release.len() <= 128
                && !self.kernel_version.is_empty()
                && self.kernel_version.len() <= 128,
            "invalid boot release identity"
        );
        ensure!(
            self.firecracker_versions.len() <= 16
                && self
                    .firecracker_versions
                    .iter()
                    .any(|version| version == firecracker),
            "boot artifact does not support this Firecracker version"
        );
        ensure!(
            self.components.len() == 3 + usize::from(self.nvidia_driver.is_some()),
            "boot component inventory is incomplete"
        );

        if let Some(version) = &self.nvidia_driver {
            ensure!(
                self.components
                    .iter()
                    .any(|component| component.name == "nvidia-driver"
                        && component.version == *version
                        && component.sha256 == self.initramfs.digest.trim_start_matches("sha256:")),
                "NVIDIA driver inventory differs from the boot filesystem"
            );
        }

        for (name, expected) in [
            ("linux", self.kernel.digest.trim_start_matches("sha256:")),
            (
                "mantissa-guest-init",
                self.programs.supervisor_sha256.as_str(),
            ),
            (
                "mantissa-sandbox-init",
                self.programs.sandbox_sha256.as_str(),
            ),
        ] {
            let matching: Vec<_> = self
                .components
                .iter()
                .filter(|component| component.name == name)
                .collect();
            ensure!(
                matching.len() == 1
                    && matching[0].sha256 == expected
                    && !matching[0].version.is_empty(),
                "boot component inventory differs from artifact bytes"
            );
        }

        ensure!(
            !self.provenance.source_repository.is_empty()
                && valid_hash(&self.provenance.dependency_lock_sha256)
                && (1..=16).contains(&self.provenance.tools.len()),
            "boot build provenance is incomplete"
        );

        Ok(())
    }

    /// Verifies the exact delivered bytes before a node or test supplies them to
    /// Firecracker.
    pub fn verify(&self, directory: &Path, architecture: &str, firecracker: &str) -> Result<()> {
        self.verify_payloads(
            &directory.join("kernel"),
            &directory.join("kernel.config"),
            &directory.join("initramfs.cpio"),
            architecture,
            firecracker,
        )
    }

    /// Checks OCI blobs through the same verifier used for native build outputs before
    /// publication.
    pub fn verify_payloads(
        &self,
        kernel: &Path,
        configuration: &Path,
        initramfs: &Path,
        architecture: &str,
        firecracker: &str,
    ) -> Result<()> {
        self.validate(architecture, firecracker)?;
        self.kernel.verify(kernel)?;
        self.kernel_configuration.verify(configuration)?;
        self.initramfs.verify(initramfs)?;
        verify_kernel(kernel, architecture)?;
        verify_kernel_configuration(
            &fs::read_to_string(configuration)?,
            architecture,
            self.nvidia_driver.is_some(),
        )?;
        initramfs::verify_archive(
            std::io::BufReader::new(fs::File::open(initramfs)?),
            &self.programs,
            self.nvidia_driver.as_deref(),
        )?;

        Ok(())
    }
}

/// Identifies the static guest executables selected independently of the host build.
/// Packagers verify these bytes before including them in a boot bundle.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Programs {
    pub architecture: String,
    pub protocol: String,
    pub build: String,
    pub supervisor_sha256: String,
    pub sandbox_sha256: String,
    /// Only a signed build with the persistent helper can host standalone sandboxes.
    #[serde(default)]
    pub sandbox_session: bool,
    /// The supervisor derives sandbox rules from the guest's NVIDIA devices.
    #[serde(default)]
    pub sandbox_gpu: bool,
}

impl Programs {
    /// Rejects an unsupported guest contract or malformed provenance before artifact
    /// contents are read.
    pub fn validate(&self, architecture: &str) -> Result<()> {
        ensure!(
            matches!(architecture, "aarch64" | "x86_64"),
            "unsupported guest architecture"
        );
        ensure!(
            self.architecture == architecture,
            "guest architecture mismatch"
        );
        ensure!(
            self.protocol == crate::PROTOCOL,
            "unsupported guest protocol"
        );
        ensure!(
            valid_hash(&self.build)
                && valid_hash(&self.supervisor_sha256)
                && valid_hash(&self.sandbox_sha256),
            "invalid guest build identity or executable digest"
        );

        Ok(())
    }

    /// Loads the build manifest that accompanies the two static guest executables.
    pub fn load(directory: &Path) -> Result<Self> {
        let bytes = fs::read(directory.join("manifest.json")).context("read guest manifest")?;

        serde_json::from_slice(&bytes).context("decode guest manifest")
    }

    /// Checks executable digests and machine types before a test or packager uses them.
    /// This does not execute artifacts or establish trust in a downloaded bundle.
    pub fn verify(&self, directory: &Path, architecture: &str) -> Result<()> {
        self.validate(architecture)?;

        for (name, expected) in [
            ("mantissa-guest-init", &self.supervisor_sha256),
            ("mantissa-sandbox-init", &self.sandbox_sha256),
        ] {
            let path = directory.join(name);
            ensure!(
                fs::metadata(&path)?.len() <= MAX_PROGRAM_BYTES,
                "guest executable size limit"
            );
            let bytes = fs::read(&path).with_context(|| format!("read guest executable {name}"))?;
            verify_static_elf(&bytes, architecture)?;
            ensure!(
                format!("{:x}", Sha256::digest(&bytes)) == *expected,
                "guest executable digest mismatch: {name}"
            );
        }

        Ok(())
    }
}

/// Requires the boot formats accepted by Firecracker rather than a compressed
/// distribution kernel.
pub fn verify_kernel(path: &Path, architecture: &str) -> Result<()> {
    if architecture == "x86_64" {
        return verify_static_elf(&fs::read(path)?, architecture);
    }

    ensure!(
        architecture == "aarch64",
        "unsupported guest kernel architecture"
    );
    let mut header = [0; 64];
    fs::File::open(path)?.read_exact(&mut header)?;
    ensure!(
        &header[56..60] == b"ARM\x64",
        "guest kernel must be an uncompressed ARM64 Image"
    );

    Ok(())
}

/// Checks the built-in drivers for both virtio transports and requires
/// signature enforcement whenever the guest can load NVIDIA modules.
pub fn verify_kernel_configuration(
    configuration: &str,
    architecture: &str,
    nvidia: bool,
) -> Result<()> {
    ensure!(
        configuration.lines().any(|line| line == "CONFIG_MODULES=y") == nvidia,
        "only the NVIDIA guest may load kernel modules"
    );

    if nvidia {
        for option in [
            "MODULE_SIG_FORCE",
            "STRICT_MODULE_RWX",
            "FW_LOADER",
            "MMU_NOTIFIER",
            "PCI_ATS",
        ] {
            let expected = format!("CONFIG_{option}=y");
            ensure!(
                configuration.lines().any(|line| line == expected),
                "NVIDIA guest requires {expected}"
            );
        }
    }

    for option in [
        "BLK_DEV_INITRD",
        "DEVTMPFS",
        "EXT4_FS",
        "EXT4_FS_SECURITY",
        "XFS_FS",
        "PCI",
        "PCI_MSI",
        "VIRTIO_PCI",
        "VIRTIO_BLK",
        "VIRTIO_NET",
        "VIRTIO_VSOCKETS",
        "HW_RANDOM_VIRTIO",
        "CGROUPS",
        "MEMCG",
        "CGROUP_PIDS",
        "CFS_BANDWIDTH",
        "NAMESPACES",
        "UNIX98_PTYS",
        "SECCOMP_FILTER",
        "SECURITY_LANDLOCK",
        "SECURITYFS",
    ] {
        let expected = format!("CONFIG_{option}=y");
        ensure!(
            configuration.lines().any(|line| line == expected),
            "boot kernel is missing built-in CONFIG_{option}"
        );
    }

    let architecture_options: &[&str] = match architecture {
        "aarch64" => &[
            "SERIAL_OF_PLATFORM",
            "RTC_DRV_PL031",
            "RTC_HCTOSYS",
            "PCI_HOST_GENERIC",
        ],
        "x86_64" => &["PVH", "KVM_GUEST", "ACPI", "CPU_SUP_INTEL", "CPU_SUP_AMD"],
        _ => anyhow::bail!("unsupported kernel configuration architecture"),
    };

    for option in architecture_options
        .iter()
        .copied()
        .chain(["SERIAL_8250_CONSOLE", "VIRTIO_MMIO"])
    {
        let expected = format!("CONFIG_{option}=y");
        ensure!(
            configuration.lines().any(|line| line == expected),
            "boot kernel is missing built-in CONFIG_{option}"
        );
    }

    ensure!(
        configuration
            .lines()
            .any(|line| line.starts_with("CONFIG_LSM=\"")
                && line.split(['\"', ',']).any(|module| module == "landlock")),
        "boot kernel does not enable Landlock in its security module list"
    );
    ensure!(
        !configuration.lines().any(|line| line == "CONFIG_SWAP=y"),
        "boot kernel must disable swap"
    );

    Ok(())
}

/// Keeps content identities canonical so registry, configuration, and inventory
/// comparisons agree.
fn valid_hash(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Rejects dynamic executables and wrong machines before they enter a guest artifact.
/// Firecracker's init filesystem has no host dynamic loader or shared libraries.
pub fn verify_static_elf(bytes: &[u8], architecture: &str) -> Result<()> {
    let machine: u16 = match architecture {
        "aarch64" => 183,
        "x86_64" => 62,
        _ => anyhow::bail!("unsupported guest architecture: {architecture}"),
    };
    ensure!(
        bytes.len() >= 64 && &bytes[..6] == b"\x7fELF\x02\x01",
        "guest executable must be little-endian ELF64"
    );
    ensure!(
        u16::from_le_bytes(bytes[18..20].try_into()?) == machine,
        "guest executable architecture mismatch"
    );

    // ELF64 records the program-header table's offset, entry size, and count here.
    // Bounds checks below reject malformed tables before any slice is accessed.
    let offset = usize::try_from(u64::from_le_bytes(bytes[32..40].try_into()?))?;
    let size = usize::from(u16::from_le_bytes(bytes[54..56].try_into()?));
    let count = usize::from(u16::from_le_bytes(bytes[56..58].try_into()?));
    ensure!(
        size >= 56 && count > 0,
        "guest executable has no valid program headers"
    );

    for index in 0..count {
        let start = offset
            .checked_add(index.checked_mul(size).context("ELF header overflow")?)
            .context("ELF header overflow")?;
        let end = start.checked_add(size).context("ELF header overflow")?;
        let header = bytes
            .get(start..end)
            .context("truncated guest ELF program header")?;
        let kind = u32::from_le_bytes(header[..4].try_into()?);
        ensure!(kind != 3, "guest executable must have no interpreter");

        // Static PIE executables can carry relocation tables without loading libraries.
        // Reject DT_NEEDED rather than rejecting their entire dynamic section.
        if kind == 2 {
            let start = usize::try_from(u64::from_le_bytes(header[8..16].try_into()?))?;
            let length = usize::try_from(u64::from_le_bytes(header[32..40].try_into()?))?;
            let end = start
                .checked_add(length)
                .context("ELF dynamic section overflow")?;
            let entries = bytes
                .get(start..end)
                .context("truncated ELF dynamic section")?;
            ensure!(length.is_multiple_of(16), "invalid ELF dynamic section");

            for entry in entries.as_chunks::<16>().0 {
                let tag = u64::from_le_bytes(entry[..8].try_into()?);
                if tag == 0 {
                    break;
                }
                ensure!(
                    tag != 1,
                    "guest executable must have no dynamic dependencies"
                );
            }
        }
    }

    Ok(())
}

/// Hashes artifact bytes with bounded memory when checking executables and kernel
/// archives.
pub fn sha256(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut bytes = [0; 64 * 1024];

    loop {
        let count = file.read(&mut bytes)?;
        if count == 0 {
            break;
        }
        digest.update(&bytes[..count]);
    }

    Ok(format!("{:x}", digest.finalize()))
}

/// Tested source and tool versions used by both native guest build workers.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Release {
    pub version: String,
    pub kernel: Kernel,
    pub firecracker: String,
    pub tools: Tools,
}

/// Kernel archive identity checked before extracting the source tree.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Kernel {
    pub version: String,
    pub sha256: String,
}

/// Tool versions checked before producing release artifacts.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    pub rust: String,
    pub capnp: String,
    pub gcc: String,
    pub binutils: String,
    pub make: String,
}

/// Reads the single checked-in definition used by guest builds and kernel fixtures.
pub fn release() -> Result<Release> {
    serde_json::from_str(include_str!("../../../guest/release.json"))
        .context("decode guest release definition")
}
