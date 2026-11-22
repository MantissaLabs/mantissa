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
    pub boot_bundle_reference: Option<String>,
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

    /// Builds the runtime pull from the saved repository and platform digest.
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
            let reference = self.boot_bundle_reference.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "resolved microVM execution requires a pinned boot bundle reference"
                )
            })?;
            validate_boot_reference(reference)?;
            anyhow::ensure!(
                self.preparation_format != 0,
                "resolved microVM execution requires a preparation format"
            );
        } else {
            anyhow::ensure!(
                self.boot_bundle_reference.is_none(),
                "OCI execution cannot select a boot bundle"
            );
        }

        Ok(())
    }
}

/// Keeps the approved registry and repository with the immutable SHA-256 index.
pub(crate) fn parse_boot_reference(source: &str) -> anyhow::Result<oci_client::Reference> {
    let reference: oci_client::Reference = source
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid OCI boot bundle reference"))?;
    let digest = reference
        .digest()
        .ok_or_else(|| anyhow::anyhow!("boot bundle reference must be pinned by SHA-256 digest"))?;
    validate_digest(digest)?;

    Ok(oci_client::Reference::with_digest(
        reference.registry().to_ascii_lowercase(),
        reference.repository().to_owned(),
        digest.to_ascii_lowercase(),
    ))
}

/// Normalizes the digest reference saved for a guest. A `cluster://` reference
/// keeps its repository name so the worker can find it on any image holder.
pub(crate) fn normalize_boot_reference(source: &str) -> anyhow::Result<String> {
    if let Some(reference) = crate::images::reference::ManagedReference::parse(source)? {
        return Ok(reference.pin(reference.digest()?));
    }

    Ok(parse_boot_reference(source)?.whole())
}

/// Requires a normalized repository and digest so another worker can
/// download the exact guest that was approved for this workload.
pub(crate) fn validate_boot_reference(source: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        source.contains('@'),
        "saved boot bundle has no approved repository reference, resubmit the microVM workload"
    );
    anyhow::ensure!(
        normalize_boot_reference(source)? == source,
        "saved boot bundle reference must contain a normalized registry, repository, and digest"
    );

    Ok(())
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
        boot_bundle_reference: None,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// Admission removes mutable tags while keeping the approved repository and exact digest.
    #[test]
    fn boot_reference_normalizes_a_tagged_digest() {
        let digest = format!("sha256:{}", "ab".repeat(32));
        let source = format!("Registry.example:5000/guest/kernel:release@{digest}");
        let expected = format!("registry.example:5000/guest/kernel@{digest}");

        let reference = parse_boot_reference(&source).expect("parse approved boot reference");

        assert_eq!(reference.whole(), expected);
        assert_eq!(reference.digest(), Some(digest.as_str()));
    }

    /// Legacy rows remain identifiable but cannot be launched against the current default.
    #[test]
    fn boot_reference_rejects_a_legacy_digest_without_a_repository() {
        let digest = format!("sha256:{}", "ab".repeat(32));

        let error = validate_boot_reference(&digest).expect_err("digest-only record must fail");

        assert!(error.to_string().contains("resubmit the microVM workload"));
    }
}
