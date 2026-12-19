use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

use super::{ARTIFACT_TYPE, BootConfiguration, CONFIG_MEDIA_TYPE, Descriptor};

pub const INDEX_MEDIA_TYPE: &str = "application/vnd.oci.image.index.v1+json";
pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";

/// One architecture's kernel and initramfs descriptors are authenticated through the
/// signed index.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootManifest {
    pub schema_version: u32,
    pub media_type: String,
    pub artifact_type: String,
    pub config: Descriptor,
    pub layers: Vec<Descriptor>,
}

impl BootManifest {
    /// Requires the manifest and configuration to describe exactly the same three payload
    /// blobs.
    pub fn validate(&self, configuration: &BootConfiguration) -> Result<()> {
        ensure!(
            self.schema_version == 2
                && self.media_type == MANIFEST_MEDIA_TYPE
                && self.artifact_type == ARTIFACT_TYPE,
            "unsupported boot manifest"
        );
        self.config.validate(CONFIG_MEDIA_TYPE, 1024 * 1024)?;
        ensure!(self.layers.len() == 3, "boot manifest payload count");

        for expected in [
            &configuration.kernel,
            &configuration.kernel_configuration,
            &configuration.initramfs,
        ] {
            ensure!(
                self.layers
                    .iter()
                    .filter(|descriptor| *descriptor == expected)
                    .count()
                    == 1,
                "boot manifest payload differs from its configuration"
            );
        }

        Ok(())
    }
}

/// OCI platform spelling is kept at the registry boundary and normalized for node
/// selection.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    pub os: String,
    pub architecture: String,
}

/// The signed index binds a platform to the exact manifest bytes a node must download.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PlatformManifest {
    pub media_type: String,
    pub digest: String,
    pub size: u64,
    pub platform: Platform,
}

impl PlatformManifest {
    /// Uses the ordinary descriptor verifier after selecting a Linux architecture from
    /// the index.
    pub fn descriptor(&self) -> Descriptor {
        Descriptor {
            media_type: self.media_type.clone(),
            digest: self.digest.clone(),
            size: self.size,
        }
    }
}

/// The signed standard index pins the companion so a moved tag cannot change
/// which NVIDIA guest an administrator approves.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GuestAnnotations {
    #[serde(rename = "io.mantissa.guest.nvidia.digest")]
    pub nvidia_digest: String,
}

/// Signed release entry point shared by native ARM64 and AMD64 build artifacts.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BootIndex {
    pub schema_version: u32,
    pub media_type: String,
    pub artifact_type: String,
    pub manifests: Vec<PlatformManifest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations: Option<GuestAnnotations>,
}

impl BootIndex {
    /// Rejects ambiguous or unsupported platforms before choosing one architecture's boot
    /// manifest.
    pub fn select(&self, architecture: &str) -> Result<&PlatformManifest> {
        ensure!(
            self.schema_version == 2
                && self.media_type == INDEX_MEDIA_TYPE
                && self.artifact_type == ARTIFACT_TYPE
                && (1..=2).contains(&self.manifests.len()),
            "unsupported boot index"
        );
        if let Some(annotations) = &self.annotations {
            ensure!(
                annotations
                    .nvidia_digest
                    .strip_prefix("sha256:")
                    .is_some_and(super::valid_hash),
                "invalid signed NVIDIA guest digest"
            );
        }

        let expected = match architecture {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            _ => anyhow::bail!("unsupported boot architecture"),
        };
        let mut architectures = std::collections::BTreeSet::new();

        for manifest in &self.manifests {
            ensure!(
                manifest.platform.os == "linux"
                    && matches!(manifest.platform.architecture.as_str(), "amd64" | "arm64")
                    && architectures.insert(&manifest.platform.architecture),
                "boot index repeats or has an unsupported platform"
            );
            manifest
                .descriptor()
                .validate(MANIFEST_MEDIA_TYPE, 1024 * 1024)?;
        }

        self.manifests
            .iter()
            .find(|manifest| manifest.platform.architecture == expected)
            .ok_or_else(|| anyhow::anyhow!("boot index has no manifest for this architecture"))
    }
}
