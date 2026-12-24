//! Sandbox policy shared by the host, guest, and enforcement helper.
//! Keeping this crate independent lets static guest builds avoid the orchestrator.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[cfg(feature = "wire")]
pub mod wire;

/// Executable that applies the policy before replacing itself with the workload.
pub const MANTISSA_SANDBOX_HELPER_BINARY_NAME: &str = "mantissa-sandbox-init";

/// Environment variable carrying the serialized policy to the enforcement helper.
pub const MANTISSA_SANDBOX_POLICY_ENV_VAR: &str = "MANTISSA_SANDBOX_POLICY";

/// Operator override for locating the helper on the executing host.
pub const MANTISSA_SANDBOX_HELPER_HOST_ENV_VAR: &str = "MANTISSA_SANDBOX_HELPER_PATH";

/// Workload-local helper path used by Docker injection and guest packaging.
pub const MANTISSA_SANDBOX_HELPER_PATH: &str = "/mantissa-sandbox-init";

/// Helper argument that validates restrictions without starting the workload.
pub const MANTISSA_SANDBOX_CHECK_ARGUMENT: &str = "--check";

/// Required only for standalone environments whose main process waits for exec.
pub const SANDBOX_SESSION: &str = "sandbox-session";
/// Preflight a helper with standalone session support before launching the workload.
pub const CHECK_SESSION: &str = "--check-session";
pub const HOLD: &str = "--hold";
pub const CHECK_READY: &str = "--check-ready";

/// Filesystem access granted by a policy before the workload starts.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSandboxAccessMode {
    Read,
    Write,
    ReadWrite,
}

/// Distinguishes directory traversal grants from access to one file.
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSandboxPathKind {
    #[default]
    Directory,
    File,
}

/// Filesystem grant resolved by the helper inside the workload's filesystem.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RuntimeSandboxPathRule {
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    pub path: PathBuf,
    #[serde(default)]
    pub kind: RuntimeSandboxPathKind,
    pub access: RuntimeSandboxAccessMode,
    /// Skip this grant if the path is missing. The helper never creates it.
    #[serde(default)]
    pub optional: bool,
}

impl RuntimeSandboxPathRule {
    /// Grants access beneath a directory when translating workload permissions.
    pub fn directory(path: impl Into<PathBuf>, access: RuntimeSandboxAccessMode) -> Self {
        Self {
            path: path.into(),
            kind: RuntimeSandboxPathKind::Directory,
            access,
            optional: false,
        }
    }

    /// Grants access to one file without exposing its sibling files.
    pub fn file(path: impl Into<PathBuf>, access: RuntimeSandboxAccessMode) -> Self {
        Self {
            path: path.into(),
            kind: RuntimeSandboxPathKind::File,
            access,
            optional: false,
        }
    }

    /// Allow images that omit this path to run without the grant.
    #[must_use]
    pub fn optional(mut self) -> Self {
        self.optional = true;
        self
    }
}

/// NVIDIA compute devices selected by the runtime. Only driver-assigned
/// minor numbers can contribute paths to this list.
#[derive(Debug, Default)]
pub struct NvidiaComputeDevices {
    paths: Vec<String>,
}

impl NvidiaComputeDevices {
    /// Both runtimes grant the control device once per GPU workload.
    pub const CONTROL_DEVICE: &str = "/dev/nvidiactl";

    /// Names the assigned cards in the workload's device namespace. They
    /// share one control device and one unified memory device.
    pub fn from_minors(minors: &[u32]) -> Self {
        if minors.is_empty() {
            return Self::default();
        }

        let mut paths = Vec::with_capacity(minors.len() + 2);
        paths.extend(minors.iter().map(|minor| format!("/dev/nvidia{minor}")));
        paths.push(Self::CONTROL_DEVICE.into());
        paths.push("/dev/nvidia-uvm".into());

        Self { paths }
    }

    /// Finds the unified memory driver in Linux's device registry. Its
    /// major number is assigned when the module loads and can vary by boot.
    pub fn uvm_major(devices: &str) -> Option<u32> {
        devices.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            let major = fields.next()?;
            if fields.next()? == "nvidia-uvm" {
                major.parse().ok()
            } else {
                None
            }
        })
    }

    /// Gives the runtime the exact files to verify and expose to the workload.
    pub fn paths(&self) -> &[String] {
        &self.paths
    }

    /// Grants the compute devices and the driver metadata needed to look up
    /// device numbers and parameters. Each runtime controls card discovery.
    pub fn grant_access(&self, policy: &mut RuntimeSandboxPolicy) {
        if self.paths.is_empty() {
            return;
        }

        policy.filesystem.extend(
            self.paths.iter().map(|path| {
                RuntimeSandboxPathRule::file(path, RuntimeSandboxAccessMode::ReadWrite)
            }),
        );

        let read = RuntimeSandboxAccessMode::Read;
        policy.filesystem.extend([
            RuntimeSandboxPathRule::file("/proc/driver/nvidia/params", read),
            RuntimeSandboxPathRule::file("/proc/devices", read),
        ]);
    }
}

/// Selects whether the helper must block workload network access.
#[derive(
    Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash,
)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum RuntimeSandboxNetworkMode {
    #[default]
    AllowAll,
    Blocked,
}

/// Restrictions passed unchanged from the runtime to the enforcement helper.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct RuntimeSandboxPolicy {
    #[serde(default)]
    #[cfg_attr(feature = "openapi", schema(value_type = Option<String>))]
    pub working_directory: Option<PathBuf>,
    #[serde(default)]
    pub filesystem: Vec<RuntimeSandboxPathRule>,
    #[serde(default)]
    pub network: RuntimeSandboxNetworkMode,
}

impl RuntimeSandboxPolicy {
    /// Serializes the policy so create and exec enter the helper with the same rules.
    pub fn encode_env_value(&self) -> Result<String, RuntimeSandboxPolicyCodecError> {
        ron::ser::to_string(self)
            .map_err(|err| RuntimeSandboxPolicyCodecError::Encode(err.to_string()))
    }

    /// Restores the runtime policy before the helper applies any workload restrictions.
    pub fn decode_env_value(value: &str) -> Result<Self, RuntimeSandboxPolicyCodecError> {
        ron::from_str(value).map_err(|err| RuntimeSandboxPolicyCodecError::Decode(err.to_string()))
    }
}

/// Errors returned while transporting one runtime sandbox policy through helper env vars.
#[derive(Clone, Debug, Error, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RuntimeSandboxPolicyCodecError {
    #[error("sandbox policy encode failed: {0}")]
    Encode(String),

    #[error("sandbox policy decode failed: {0}")]
    Decode(String),
}
