//! Whole-device GPU requirements shared by workload clients and the scheduler.

use crate::resources::parse_bytes;
use mantissa_protocol::workload::gpu_request;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};
use std::fmt;
use std::str::FromStr;

/// Compare CUDA versions numerically, including versions with two-digit major numbers.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(try_from = "String", into = "String")]
pub struct ComputeCapability {
    major: u16,
    minor: u16,
}

impl ComputeCapability {
    /// An absent version matches only requests without a compute requirement.
    pub fn is_unknown(&self) -> bool {
        self.major == 0
    }

    /// Decode the optional version reported by a peer or saved in the inventory.
    pub fn read(value: capnp::text::Reader<'_>) -> capnp::Result<Self> {
        let version = value.to_str()?;
        if version.is_empty() {
            return Ok(Self::default());
        }

        version.parse().map_err(capnp::Error::failed)
    }
}

impl FromStr for ComputeCapability {
    type Err = String;

    /// Reject ambiguous versions and reserve zero for an unknown capability.
    fn from_str(value: &str) -> Result<Self, String> {
        let invalid = || {
            format!("invalid CUDA compute capability '{value}', expected major.minor such as 9.0")
        };
        let (major, minor) = value.split_once('.').ok_or_else(invalid)?;
        if !major
            .bytes()
            .chain(minor.bytes())
            .all(|b| b.is_ascii_digit())
        {
            return Err(invalid());
        }

        let major = major.parse().map_err(|_| invalid())?;
        let minor = minor.parse().map_err(|_| invalid())?;
        if major == 0 {
            return Err(invalid());
        }

        Ok(Self { major, minor })
    }
}

impl TryFrom<String> for ComputeCapability {
    type Error = String;

    /// Apply the CLI version syntax to manifests and node configuration.
    fn try_from(value: String) -> Result<Self, String> {
        value.parse()
    }
}

impl From<ComputeCapability> for String {
    /// Preserve the wire distinction between an unknown capability and a version.
    fn from(value: ComputeCapability) -> Self {
        if value.is_unknown() {
            return String::new();
        }

        format!("{}.{}", value.major, value.minor)
    }
}

/// A count of exclusive GPUs with the same minimum requirements on each device.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(deny_unknown_fields)]
pub struct GpuRequest {
    /// Omit the GPU request entirely for CPU-only workloads.
    #[cfg_attr(feature = "openapi", schema(minimum = 1))]
    pub count: u32,
    /// Model name or family, for example H100.
    #[serde(
        default,
        skip_serializing_if = "String::is_empty",
        deserialize_with = "read_model"
    )]
    pub model: String,
    /// Minimum memory on each GPU, for example 16GiB.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[serde(
        default,
        rename = "min_memory",
        with = "memory",
        skip_serializing_if = "memory::unspecified"
    )]
    pub min_memory_bytes: u64,
    /// Minimum CUDA compute capability, for example 9.0.
    #[cfg_attr(feature = "openapi", schema(value_type = String))]
    #[serde(default, skip_serializing_if = "ComputeCapability::is_unknown")]
    pub min_compute_capability: ComputeCapability,
}

impl GpuRequest {
    /// Request whole devices without restricting the hardware model.
    pub fn count(count: u32) -> Self {
        Self {
            count,
            ..Self::default()
        }
    }

    /// CPU-only workloads omit GPU requirements from manifests and REST requests.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// A count alone cannot describe which peers can serve a constrained request.
    pub fn is_constrained(&self) -> bool {
        !self.model.is_empty()
            || self.min_memory_bytes > 0
            || !self.min_compute_capability.is_unknown()
    }

    /// An explicit request must reserve at least one device. An omitted request defaults to zero.
    pub fn requested<'de, D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        let request = Self::deserialize(input)?;
        if request.is_empty() {
            return Err(D::Error::custom("gpu.count must be positive"));
        }

        Ok(request)
    }

    /// Decode peer requests before admission so malformed constraints cannot be ignored.
    pub fn read(reader: gpu_request::Reader<'_>) -> capnp::Result<Self> {
        let model = reader.get_model()?.to_str()?;
        if !model.is_empty() {
            validate_model(model).map_err(capnp::Error::failed)?;
        }

        let request = Self {
            count: reader.get_count(),
            model: model.to_owned(),
            min_memory_bytes: reader.get_min_memory_bytes(),
            min_compute_capability: ComputeCapability::read(reader.get_min_compute_capability()?)?,
        };
        if request.is_empty() && request.is_constrained() {
            return Err(capnp::Error::failed(
                "GPU constraints require a positive count".into(),
            ));
        }

        Ok(request)
    }

    /// Keep persisted workload requirements identical to the ones sent for lease preparation.
    pub fn write<'a>(&self, initialize: impl FnOnce() -> gpu_request::Builder<'a>) {
        // Leave the pointer null for CPU-only workloads. A malformed request
        // with constraints still needs to reach the worker for validation.
        if self.is_empty() && !self.is_constrained() {
            return;
        }

        let mut builder = initialize();
        builder.set_count(self.count);
        if !self.model.is_empty() {
            builder.set_model(&self.model);
        }
        builder.set_min_memory_bytes(self.min_memory_bytes);
        if !self.min_compute_capability.is_unknown() {
            builder.set_min_compute_capability(String::from(self.min_compute_capability));
        }
    }
}

impl fmt::Display for GpuRequest {
    /// Show the device constraints alongside the requested count in CLI output.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.count)?;
        if !self.model.is_empty() {
            write!(f, " {}", self.model)?;
        }
        if self.min_memory_bytes > 0 {
            write!(
                f,
                ", at least {} per GPU",
                memory::quantity(self.min_memory_bytes)
            )?;
        }
        if !self.min_compute_capability.is_unknown() {
            write!(
                f,
                ", compute capability >= {}",
                String::from(self.min_compute_capability)
            )?;
        }
        Ok(())
    }
}

/// Bound model names before including them in a workload or replicated capacity summary.
pub fn validate_model(model: &str) -> Result<(), String> {
    if model.len() > 128
        || model.trim() != model
        || !model.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        || !model.bytes().any(|b| b.is_ascii_alphanumeric())
    {
        return Err(
            "GPU model must be a nonempty name of at most 128 printable ASCII characters".into(),
        );
    }
    Ok(())
}

/// Reject explicitly empty model names instead of silently allowing any GPU.
pub fn read_model<'de, D: Deserializer<'de>>(input: D) -> Result<String, D::Error> {
    let model = String::deserialize(input)?;
    validate_model(&model).map_err(D::Error::custom)?;
    Ok(model)
}

/// Use the same exact byte quantities in manifests, worker config and CLI requests.
pub mod memory {
    use super::*;

    /// Omit an unrestricted memory requirement.
    pub fn unspecified(bytes: &u64) -> bool {
        *bytes == 0
    }

    /// Render without rounding so reusing a request never changes its minimum.
    pub fn quantity(bytes: u64) -> String {
        if bytes.is_multiple_of(1 << 30) {
            format!("{}GiB", bytes >> 30)
        } else if bytes.is_multiple_of(1 << 20) {
            format!("{}MiB", bytes >> 20)
        } else {
            format!("{bytes}B")
        }
    }

    /// Return the quantity in a form that a workload manifest accepts.
    pub fn serialize<S: Serializer>(bytes: &u64, output: S) -> Result<S::Ok, S::Error> {
        output.serialize_str(&quantity(*bytes))
    }

    /// Parse the minimum once before comparing devices.
    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<u64, D::Error> {
        parse_bytes(&String::deserialize(input)?).map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::resources::WorkloadResources;

    /// A manifest and the lease protocol must describe the same per-device requirements.
    #[test]
    fn gpu_request_round_trips_through_ron_and_capnp() -> anyhow::Result<()> {
        let resources: WorkloadResources = ron::from_str(
            r#"(
            cpu_millis: 2000,
            memory_mb: 4096,
            gpu: (
                count: 4,
                model: "H100",
                min_memory: "70GiB",
                min_compute_capability: "9.0",
            ),
        )"#,
        )?;
        let request = resources.gpu;
        assert_eq!(request.count, 4);
        assert_eq!(request.min_memory_bytes, 70 << 30);
        assert_eq!(request.model, "H100");
        assert_eq!(request.min_compute_capability, "9.0".parse().unwrap());

        let saved = ron::to_string(&request)?;
        assert_eq!(ron::from_str::<GpuRequest>(&saved)?, request);

        let mut message = capnp::message::Builder::new_default();
        request.write(|| message.init_root());
        assert_eq!(GpuRequest::read(message.get_root_as_reader()?)?, request);
        Ok(())
    }

    /// Reject malformed constraints and obsolete counts so admission cannot drop a GPU request.
    #[test]
    fn malformed_gpu_requests_are_rejected() {
        for field in [
            "gpu_count: 1",
            "gpu: (count: 0)",
            "gpu: (model: \"A100\")",
            "gpu: (count: 1, model: \" \")",
            "gpu: (count: 1, min_memory: \"0GiB\")",
            "gpu: (count: 1, min_memory: \"18446744073709551615GiB\")",
            "gpu: (count: 1, min_compute_capability: \"9\")",
            "gpu: (count: 1, min_compute_capability: \"9.1.1\")",
            "gpu: (count: 1, allocation: shared)",
        ] {
            let input = format!("(cpu_millis: 1000, memory_mb: 256, {field})");
            assert!(
                ron::from_str::<WorkloadResources>(&input).is_err(),
                "accepted {field}"
            );
        }

        let mut message = capnp::message::Builder::new_default();
        let mut gpu = message.init_root::<gpu_request::Builder>();
        gpu.set_model("H100");
        assert!(
            GpuRequest::read(gpu.into_reader()).is_err(),
            "accepted constraints without a count"
        );
    }
}
