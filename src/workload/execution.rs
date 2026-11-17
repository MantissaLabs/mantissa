use serde::{Deserialize, Serialize};

use crate::runtime::resources::RuntimeReservation;
use crate::runtime::types::{RuntimeSandboxPolicy, RuntimeSupportContract};

pub(crate) mod codec;

/// Immutable artifact choices inherited by every retry of one controller revision.
/// Local cache paths and registry credentials never belong to this record.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ResolvedExecution {
    pub source_reference: String,
    pub image_digest: String,
    pub boot_bundle_digest: Option<String>,
    pub preparation_format: u32,
    pub sandbox_policy: Option<RuntimeSandboxPolicy>,
    pub image_platforms: Vec<ImagePlatformManifest>,
}

/// Platform manifests covered by the image or index authorized for a controller revision.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ImagePlatformManifest {
    pub architecture: String,
    pub manifest_digest: String,
    pub boot_manifest_digest: Option<String>,
}

/// Platform manifests retained by one workload after its executing node is selected.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct SelectedExecutionPlatform {
    pub architecture: String,
    pub image_manifest_digest: String,
    pub boot_manifest_digest: Option<String>,
}

/// Exact runtime contract and charged resources saved before an instance can be launched.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
pub struct ExecutionAssignment {
    pub platform: Option<SelectedExecutionPlatform>,
    pub contract: RuntimeSupportContract,
    pub resources: RuntimeReservation,
}

impl SelectedExecutionPlatform {
    /// Rejects mutable manifests before a saved platform can be reused by another attempt.
    pub(crate) fn validate(&self, microvm: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.architecture.is_empty(),
            "selected image architecture cannot be empty"
        );
        validate_digest(&self.image_manifest_digest)?;
        if microvm {
            validate_digest(self.boot_manifest_digest.as_deref().ok_or_else(|| {
                anyhow::anyhow!("selected microVM platform requires a boot manifest")
            })?)?;
        } else {
            anyhow::ensure!(
                self.boot_manifest_digest.is_none(),
                "OCI platform cannot select a boot manifest"
            );
        }

        Ok(())
    }

    /// Compares registry and Rust architecture names before placement or local admission.
    pub(crate) fn matches_architecture(&self, architecture: &str) -> bool {
        canonical_architecture(&self.architecture) == canonical_architecture(architecture)
    }
}

/// Normalizes the two architecture aliases used by OCI registries and Linux host discovery.
pub(crate) fn canonical_architecture(architecture: &str) -> &str {
    match architecture {
        "amd64" => "x86_64",
        "arm64" => "aarch64",
        value => value,
    }
}

impl ResolvedExecution {
    /// Selects only manifests covered by the accepted revision, without resolving its tag again.
    pub(crate) fn platform(&self, architecture: &str) -> anyhow::Result<&ImagePlatformManifest> {
        self.image_platforms
            .iter()
            .find(|platform| {
                canonical_architecture(&platform.architecture)
                    == canonical_architecture(architecture)
            })
            .ok_or_else(|| {
                anyhow::anyhow!("accepted image has no manifest for this Linux architecture")
            })
    }

    /// Uses saved immutable digests for launch while retaining the submitted reference for display.
    pub(crate) fn runtime_image(&self, assignment: Option<&ExecutionAssignment>) -> String {
        let digest = assignment
            .and_then(|assignment| assignment.platform.as_ref())
            .map_or(self.image_digest.as_str(), |platform| {
                platform.image_manifest_digest.as_str()
            });
        let source = self
            .source_reference
            .split('@')
            .next()
            .unwrap_or(&self.source_reference);

        format!("{source}@{digest}")
    }

    /// Rejects incomplete or mutable artifact identities before they enter a saved revision.
    pub(crate) fn validate(&self, microvm: bool) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.source_reference.trim().is_empty(),
            "resolved image source cannot be empty"
        );
        validate_digest(&self.image_digest)?;

        anyhow::ensure!(
            !self.image_platforms.is_empty() && self.image_platforms.len() <= 32,
            "resolved image requires bounded platform manifests"
        );
        let mut architectures = std::collections::BTreeSet::new();

        for platform in &self.image_platforms {
            anyhow::ensure!(
                architectures.insert(platform.architecture.as_str()),
                "resolved image repeats a Linux architecture"
            );
            anyhow::ensure!(
                ["x86_64", "aarch64"].contains(&platform.architecture.as_str()),
                "unsupported resolved image architecture"
            );
            validate_digest(&platform.manifest_digest)?;

            if microvm {
                validate_digest(platform.boot_manifest_digest.as_deref().ok_or_else(|| {
                    anyhow::anyhow!("resolved microVM platform requires a boot manifest")
                })?)?;
            } else {
                anyhow::ensure!(
                    platform.boot_manifest_digest.is_none(),
                    "OCI platform cannot select a boot manifest"
                );
            }
        }

        if microvm {
            let digest = self.boot_bundle_digest.as_deref().ok_or_else(|| {
                anyhow::anyhow!("resolved microVM execution requires a boot bundle digest")
            })?;
            validate_digest(digest)?;
            anyhow::ensure!(
                self.preparation_format != 0,
                "resolved microVM execution requires a preparation format"
            );
        } else {
            anyhow::ensure!(
                self.boot_bundle_digest.is_none(),
                "OCI execution cannot select a boot bundle"
            );
        }

        Ok(())
    }
}

/// Checks descriptor identities shared by controller revisions and platform assignments.
pub(crate) fn validate_digest(digest: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        digest.strip_prefix("sha256:").is_some_and(
            |value| value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        ),
        "artifact digest must be a SHA-256 identity"
    );

    Ok(())
}

/// Supplies immutable execution choices to codec tests without coupling them to a registry.
#[cfg(test)]
pub(crate) fn test_execution_metadata()
-> (ResolvedExecution, RuntimeSandboxPolicy, ExecutionAssignment) {
    use crate::runtime::types::RuntimeSupportProfile;

    let policy = RuntimeSandboxPolicy::default();
    let resolved = ResolvedExecution {
        source_reference: "registry.example/application:latest".into(),
        image_digest: format!("sha256:{}", "ab".repeat(32)),
        boot_bundle_digest: None,
        preparation_format: 0,
        sandbox_policy: Some(policy.clone()),
        image_platforms: vec![ImagePlatformManifest {
            architecture: "aarch64".into(),
            manifest_digest: format!("sha256:{}", "cd".repeat(32)),
            boot_manifest_digest: None,
        }],
    };
    let contract = RuntimeSupportProfile::default().contracts.remove(0);
    let resources = contract
        .overhead
        .reserve(250, 128 * 1024 * 1024, false)
        .expect("test reservation");
    let assignment = ExecutionAssignment {
        platform: Some(SelectedExecutionPlatform {
            architecture: "aarch64".into(),
            image_manifest_digest: format!("sha256:{}", "cd".repeat(32)),
            boot_manifest_digest: None,
        }),
        contract,
        resources,
    };

    (resolved, policy, assignment)
}
