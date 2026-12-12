use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Bound configuration reads at both registry publication and image preparation.
pub(crate) const MAX_CONFIG_BYTES: u64 = 1 << 20;

/// Registry access and filesystem limits shared by submissions and local preparation.
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct ImagesConfig {
    pub registries: BTreeMap<String, RegistryConfig>,
    pub signatures: SignaturePolicy,
    pub max_manifest_bytes: u64,
    pub max_config_bytes: u64,
    pub max_layer_bytes: u64,
    pub max_compressed_bytes: u64,
    pub max_expanded_bytes: u64,
    pub max_layers: usize,
    pub max_platforms: usize,
    pub max_inodes: u64,
    pub max_transfers: usize,
    pub max_waiters: usize,
    pub max_redirects: usize,
    pub deadline_secs: u64,
    pub disk_headroom_bytes: u64,
    pub max_disk_bytes: u64,
    pub umoci: PathBuf,
    pub mke2fs: PathBuf,
}

impl Default for ImagesConfig {
    /// Bounds untrusted registry and layer input before allocating preparation storage.
    fn default() -> Self {
        Self {
            registries: BTreeMap::new(),
            signatures: SignaturePolicy::default(),
            max_manifest_bytes: 2 << 20,
            max_config_bytes: MAX_CONFIG_BYTES,
            max_layer_bytes: 2 << 30,
            max_compressed_bytes: 4 << 30,
            max_expanded_bytes: 8 << 30,
            max_layers: 128,
            max_platforms: 32,
            max_inodes: 262_144,
            max_transfers: 4,
            max_waiters: 64,
            max_redirects: 5,
            deadline_secs: 300,
            disk_headroom_bytes: 256 << 20,
            max_disk_bytes: 12 << 30,
            umoci: "umoci".into(),
            mke2fs: "mke2fs".into(),
        }
    }
}

/// Operator trust settings for one registry, without workload login material.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct RegistryConfig {
    pub allow_http: bool,
    pub certificate_authorities: Vec<PathBuf>,
    pub authentication_hosts: Vec<String>,
}

/// Sigstore verification uses operator trust roots and never an online signing service.
#[derive(Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(default)]
pub struct SignaturePolicy {
    pub required: bool,
    pub trusted_root: Option<PathBuf>,
    pub public_keys: Vec<PathBuf>,
    pub identity: Option<String>,
    pub issuer: Option<String>,
}

impl ImagesConfig {
    /// Rejects invalid limits at startup so registry work cannot bypass admission bounds.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.max_manifest_bytes > 0
                && self.max_config_bytes > 0
                && self.max_config_bytes <= MAX_CONFIG_BYTES
                && self.max_layer_bytes > 0
                && self.max_compressed_bytes >= self.max_layer_bytes
                && self.max_expanded_bytes > 0
                && self.max_layers > 0
                && self.max_layers <= 1024
                && self.max_platforms > 0
                && self.max_platforms <= 32
                && self.max_inodes > 0
                && self.max_transfers > 0
                && self.max_waiters >= self.max_transfers
                && self.max_waiters <= tokio::sync::Semaphore::MAX_PERMITS
                && self.deadline_secs > 0
                && self.max_redirects <= 10,
            "image transfer and preparation limits are invalid"
        );

        anyhow::ensure!(
            self.disk_headroom_bytes > 0 && self.disk_headroom_bytes < self.max_disk_bytes,
            "image disk headroom must fit below its maximum capacity"
        );

        anyhow::ensure!(
            !self.umoci.as_os_str().is_empty() && !self.mke2fs.as_os_str().is_empty(),
            "image preparation tool paths cannot be empty"
        );

        if self.signatures.required {
            anyhow::ensure!(
                self.signatures.trusted_root.is_some(),
                "image signature policy requires a trust root"
            );

            anyhow::ensure!(
                !self.signatures.public_keys.is_empty()
                    || (self.signatures.identity.is_some() && self.signatures.issuer.is_some()),
                "image signature policy requires a public key or a certificate identity and issuer"
            );
        }

        anyhow::ensure!(
            self.signatures.public_keys.len() <= 32,
            "image signature public key count exceeds its limit"
        );

        for (registry, configuration) in &self.registries {
            anyhow::ensure!(
                configuration.certificate_authorities.len() <= 32
                    && configuration.authentication_hosts.len() <= 32,
                "image registry trust settings exceed their limits"
            );
            anyhow::ensure!(
                !registry.is_empty() && !registry.contains(['/', '@', ' ', '\\']),
                "invalid image registry host"
            );

            for host in &configuration.authentication_hosts {
                anyhow::ensure!(
                    !host.is_empty() && !host.contains(['/', '@', ' ', '\\']),
                    "invalid registry authentication host"
                );
            }
        }

        Ok(())
    }
}
