use serde::{Deserialize, Serialize};

use super::types::RuntimeCapabilities;
use crate::workload::model::{ExecutionPlatform, IsolationMode};

/// Execution selectors and features provided together by one runtime backend.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RuntimeSupportContract {
    pub execution_platform: ExecutionPlatform,
    pub isolation_mode: IsolationMode,
    pub isolation_profile: Option<String>,
    pub feature_flags: Vec<String>,
}

impl RuntimeSupportContract {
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
                .map(ToOwned::to_owned),
            feature_flags: Vec::new(),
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
    fn supports(
        &self,
        execution_platform: ExecutionPlatform,
        isolation_mode: IsolationMode,
        isolation_profile: Option<&str>,
        feature_flags: &[String],
    ) -> bool {
        let isolation_profile = isolation_profile
            .map(str::trim)
            .filter(|value| !value.is_empty());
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
            capabilities.feature_flags(),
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
        Self { contracts }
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

    /// Selects a deterministic profile when peer values contain concurrent support observations.
    pub fn preferred(left: Option<&Self>, right: Option<&Self>) -> Option<Self> {
        match (left, right) {
            (Some(left), Some(right)) => Some(
                if (left.contracts.len(), &left.contracts)
                    >= (right.contracts.len(), &right.contracts)
                {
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
