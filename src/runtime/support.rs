use serde::{Deserialize, Serialize};

use super::resources::RuntimeOverhead;
use super::types::RuntimeCapabilities;
use crate::workload::model::{ExecutionPlatform, IsolationMode};

/// Launch inputs shared by the OCI drivers, separate from optional process operations.
pub const OCI_EXECUTION_FEATURES: &[&str] = &[
    "mounts",
    "tty",
    "network-attachments",
    "secret-files",
    "host-ports",
    "gpu",
];

/// Resolves omitted microVM profiles consistently before matching or saving a launch.
pub(crate) fn default_isolation_profile(
    platform: ExecutionPlatform,
    isolation: IsolationMode,
) -> Option<&'static str> {
    match (platform, isolation) {
        (ExecutionPlatform::MicroVm, IsolationMode::Standard) => Some("firecracker"),
        (ExecutionPlatform::MicroVm, IsolationMode::Sandboxed) => Some("firecracker-nono"),
        _ => None,
    }
}

/// Execution selectors and features provided together by one runtime backend.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuntimeSupportContract {
    pub execution_platform: ExecutionPlatform,
    pub isolation_mode: IsolationMode,
    pub isolation_profile: Option<String>,
    pub feature_flags: Vec<String>,
    pub overhead: RuntimeOverhead,
    pub backend_kind: String,
}

impl RuntimeSupportContract {
    /// Encodes a complete backend contract so peer and assignment records cannot diverge.
    pub(crate) fn write_capnp(
        &self,
        mut target: mantissa_protocol::topology::runtime_support_contract::Builder<'_>,
    ) {
        target.set_execution_platform(self.execution_platform.as_str());
        target.set_isolation_mode(self.isolation_mode.as_str());
        target.set_isolation_profile(self.isolation_profile.as_deref().unwrap_or_default());
        target.set_backend_kind(&self.backend_kind);
        self.overhead.write_capnp(target.reborrow().init_overhead());

        let mut features = target.init_feature_flags(self.feature_flags.len() as u32);
        for (index, feature) in self.feature_flags.iter().enumerate() {
            features.set(index as u32, feature);
        }
    }

    /// Decodes one indivisible contract, retaining its backend identity and allowance generation.
    pub(crate) fn read_capnp(
        reader: mantissa_protocol::topology::runtime_support_contract::Reader<'_>,
    ) -> capnp::Result<Self> {
        let platform = reader
            .get_execution_platform()?
            .to_str()?
            .parse()
            .map_err(|_| capnp::Error::failed("invalid runtime execution platform".into()))?;
        let isolation = reader
            .get_isolation_mode()?
            .to_str()?
            .parse()
            .map_err(|_| capnp::Error::failed("invalid runtime isolation mode".into()))?;
        let mut contract = Self::new(
            platform,
            isolation,
            Some(reader.get_isolation_profile()?.to_str()?),
        );
        contract.backend_kind = reader.get_backend_kind()?.to_str()?.to_string();
        let features = reader
            .get_feature_flags()?
            .iter()
            .map(|value| Ok(value?.to_str()?.to_string()))
            .collect::<capnp::Result<Vec<_>>>()?;
        contract = contract.with_features(features);
        contract.overhead = RuntimeOverhead::read_capnp(reader.get_overhead()?);

        Ok(contract)
    }

    /// Defines one backend's execution selectors before its features are attached.
    pub fn new(
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
    ) -> Self {
        Self {
            execution_platform,
            isolation_mode,
            isolation_profile: isolation_profile
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .or_else(|| default_isolation_profile(execution_platform, isolation_mode))
                .map(ToOwned::to_owned),
            feature_flags: Vec::new(),
            overhead: RuntimeOverhead::default(),
            backend_kind: String::new(),
        }
    }

    /// Normalizes features within this contract so aggregation preserves backend boundaries.
    pub fn with_features<I, S>(mut self, features: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.feature_flags = features
            .into_iter()
            .map(Into::into)
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .collect();
        self.feature_flags.sort_unstable();
        self.feature_flags.dedup();
        self
    }

    /// Requires all requested selectors and features to be provided by this same backend.
    pub(crate) fn supports(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> bool {
        let isolation_profile = isolation_profile
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .or_else(|| default_isolation_profile(execution_platform, isolation_mode));
        self.execution_platform == execution_platform
            && self.isolation_mode == isolation_mode
            && self.isolation_profile.as_deref() == isolation_profile
            && feature_flags
                .iter()
                .all(|required| self.feature_flags.contains(required))
    }
}

/// Backend contracts advertised by a node for distributed workload placement.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, Hash)]
pub struct RuntimeSupportProfile {
    pub generation: u64,
    pub contracts: Vec<RuntimeSupportContract>,
}

impl Default for RuntimeSupportProfile {
    /// Supplies the ordinary OCI contract used by node and scheduler test fixtures.
    fn default() -> Self {
        Self::from_oci_capabilities(RuntimeCapabilities {
            exec: true,
            interactive_exec: true,
            logs: true,
            attach: true,
            lifecycle_events: true,
        })
    }
}

impl RuntimeSupportProfile {
    /// Defines only the Firecracker combinations backed by a measured release allowance.
    /// The backend calls this after verifying its bundle and optional sandbox helper.
    pub fn from_firecracker_contracts<I, S>(
        overhead: RuntimeOverhead,
        features: I,
        sandbox_available: bool,
    ) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        if overhead.generation == 0 {
            return Self::from_contracts([]);
        }
        let features: Vec<String> = features.into_iter().map(Into::into).collect();
        let mut standard =
            RuntimeSupportContract::new(ExecutionPlatform::MicroVm, IsolationMode::Standard, None)
                .with_features(features.clone());
        standard.overhead = overhead;
        let mut contracts = vec![standard];
        if sandbox_available {
            let mut sandbox = RuntimeSupportContract::new(
                ExecutionPlatform::MicroVm,
                IsolationMode::Sandboxed,
                None,
            )
            .with_features(features.into_iter().chain([
                "sandbox-policy".to_string(),
                mantissa_sandbox_policy::SANDBOX_SESSION.to_owned(),
            ]));
            sandbox.overhead = overhead;
            contracts.push(sandbox);
        }

        Self::from_contracts(contracts)
    }

    /// Describes a backend that supports every combination of the supplied selectors.
    pub fn new<I, J, K, L>(
        execution_platforms: I,
        isolation_modes: J,
        isolation_profiles: K,
        feature_flags: L,
    ) -> Self
    where
        I: IntoIterator<Item = ExecutionPlatform>,
        J: IntoIterator<Item = IsolationMode>,
        K: IntoIterator,
        K::Item: Into<String>,
        L: IntoIterator,
        L::Item: Into<String>,
    {
        let isolation_modes: Vec<_> = isolation_modes.into_iter().collect();
        let profiles: Vec<String> = isolation_profiles.into_iter().map(Into::into).collect();
        let features: Vec<String> = feature_flags.into_iter().map(Into::into).collect();
        let mut contracts = Vec::new();

        for platform in execution_platforms {
            for mode in &isolation_modes {
                contracts.push(RuntimeSupportContract::new(platform, *mode, None));
                for profile in &profiles {
                    contracts.push(RuntimeSupportContract::new(platform, *mode, Some(profile)));
                }
            }
        }

        Self::from_exact_contracts(contracts, features)
    }

    /// Associates one OCI backend's optional operations with its standard execution contract.
    pub fn from_oci_capabilities(capabilities: RuntimeCapabilities) -> Self {
        Self::from_exact_contracts(
            [RuntimeSupportContract::new(
                ExecutionPlatform::Oci,
                IsolationMode::Standard,
                None,
            )],
            capabilities.feature_flags().into_iter().chain(
                OCI_EXECUTION_FEATURES
                    .iter()
                    .map(|value| (*value).to_string()),
            ),
        )
    }

    /// Attaches a backend's features to each execution contract that backend provides.
    pub fn from_exact_contracts<I, J, S>(contracts: I, features: J) -> Self
    where
        I: IntoIterator<Item = RuntimeSupportContract>,
        J: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let features: Vec<String> = features.into_iter().map(Into::into).collect();
        Self::from_contracts(
            contracts
                .into_iter()
                .map(|contract| contract.with_features(features.clone())),
        )
    }

    /// Combines complete contracts without pooling features from separate backends.
    pub fn from_contracts<I>(contracts: I) -> Self
    where
        I: IntoIterator<Item = RuntimeSupportContract>,
    {
        let mut contracts: Vec<_> = contracts.into_iter().collect();
        for contract in &mut contracts {
            contract.feature_flags.sort_unstable();
            contract.feature_flags.dedup();
        }
        contracts.sort_unstable();
        contracts.dedup();
        Self {
            generation: 0,
            contracts,
        }
    }

    /// Accepts placement only when one advertised backend satisfies the complete request.
    pub fn supports_requirements(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> bool {
        self.contracts.iter().any(|contract| {
            contract.supports(
                execution_platform,
                isolation_mode,
                isolation_profile,
                feature_flags,
            )
        })
    }

    /// Filters candidate nodes by runtime family before evaluating full workload requirements.
    pub fn supports_execution_platform(&self, platform: ExecutionPlatform) -> bool {
        self.contracts
            .iter()
            .any(|contract| contract.execution_platform == platform)
    }

    /// Chooses the owner publication with the newest durable generation, including withdrawals.
    pub fn preferred(left: Option<&Self>, right: Option<&Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) => Some(
                if (left.generation, &left.contracts) >= (right.generation, &right.contracts) {
                    left.clone()
                } else {
                    right.clone()
                },
            ),
            (Some(value), None) | (None, Some(value)) => Some(value.clone()),
            (None, None) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An owner withdrawal must win over a larger stale contract set in either merge order.
    #[test]
    fn newer_empty_publication_withdraws_all_contracts() {
        let old = RuntimeSupportProfile {
            generation: 10,
            ..Default::default()
        };
        let mut withdrawn = RuntimeSupportProfile::from_contracts([]);
        withdrawn.generation = 11;

        assert_eq!(
            RuntimeSupportProfile::preferred(Some(&old), Some(&withdrawn)),
            Some(withdrawn.clone())
        );
        assert_eq!(
            RuntimeSupportProfile::preferred(Some(&withdrawn), Some(&old)),
            Some(withdrawn)
        );
    }

    /// Measured Firecracker profiles never imply other isolation/profile combinations.
    #[test]
    fn firecracker_profiles_are_exact_and_require_measured_allowances() {
        let overhead = RuntimeOverhead {
            generation: 1,
            max_vcpus: 32,
            ..Default::default()
        };
        let profile = RuntimeSupportProfile::from_firecracker_contracts(overhead, ["exec"], true);

        assert_eq!(profile.contracts.len(), 2);
        assert!(profile.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Standard,
            None,
            &["exec".into()]
        ));
        assert!(profile.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Sandboxed,
            None,
            &["sandbox-policy".into()]
        ));
        assert!(!profile.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Standard,
            Some("firecracker-nono"),
            &[]
        ));
        assert!(!profile.supports_requirements(
            ExecutionPlatform::MicroVm,
            IsolationMode::Sandboxed,
            Some("firecracker"),
            &[]
        ));
        assert!(
            RuntimeSupportProfile::from_firecracker_contracts(
                RuntimeOverhead::default(),
                ["exec"],
                true
            )
            .contracts
            .is_empty()
        );
    }
}
