use mantissa_client::gpu::{ComputeCapability, GpuRequest, memory, read_model};
use serde::{Deserialize, Serialize};
use std::path::Path;

use tracing::warn;

use crate::config;
use crate::workload::model::ExecutionPlatform;

mod inventory;

pub(crate) use inventory::{GpuInventory, gpu_priority};

/// # Description:
///
/// Identifies a GPU device using stable inventory attributes so overrides can
/// target a specific physical accelerator.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GpuDeviceSelector {
    Uuid(String),
    PciBusId(String),
    Index(u32),
}

/// # Description:
///
/// Represents the override behavior applied to a matching GPU device.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GpuDeviceOverrideAction {
    Disable,
    OverrideId(String),
}

/// # Description:
///
/// Binds a selector to an override action to control GPU inventory reporting.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GpuDeviceOverride {
    pub selector: GpuDeviceSelector,
    pub action: GpuDeviceOverrideAction,
}

/// # Description:
///
/// Reads GPU device overrides from the environment so operators can pin or
/// disable specific devices without code changes.
pub fn read_gpu_device_overrides() -> Vec<GpuDeviceOverride> {
    let raw = config::gpu_device_overrides();
    match raw {
        Some(raw) => parse_gpu_device_overrides(&raw),
        None => Vec::new(),
    }
}

/// Select the first matching rule so a specific device can take precedence
/// over a later index rule.
pub fn gpu_device_override_for<'a>(
    uuid: Option<&str>,
    pci_bus_id: Option<&str>,
    index: u32,
    overrides: &'a [GpuDeviceOverride],
) -> Option<&'a GpuDeviceOverride> {
    if overrides.is_empty() {
        return None;
    }

    let pci_bus_id = pci_bus_id.and_then(short_pci_address);

    overrides.iter().find(|entry| match &entry.selector {
        GpuDeviceSelector::Uuid(value) => uuid.is_some_and(|id| id.eq_ignore_ascii_case(value)),
        GpuDeviceSelector::PciBusId(value) => pci_bus_id
            .zip(short_pci_address(value))
            .is_some_and(|(device, selector)| device.eq_ignore_ascii_case(selector)),
        GpuDeviceSelector::Index(value) => *value == index,
    })
}

/// # Description:
///
/// Parses the override configuration string into structured overrides.
fn parse_gpu_device_overrides(raw: &str) -> Vec<GpuDeviceOverride> {
    let mut overrides = Vec::new();

    for entry in raw.split(';') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }

        match parse_gpu_device_override(trimmed) {
            Some(override_entry) => overrides.push(override_entry),
            None => warn!(target: "gpu", "ignoring invalid gpu override '{trimmed}'"),
        }
    }

    overrides
}

/// # Description:
///
/// Parses a single override entry in `selector=action` form.
fn parse_gpu_device_override(entry: &str) -> Option<GpuDeviceOverride> {
    let (selector_raw, action_raw) = entry.split_once('=')?;
    let selector = parse_override_selector(selector_raw.trim())?;
    let action = parse_override_action(action_raw.trim())?;
    Some(GpuDeviceOverride { selector, action })
}

/// Reject malformed selectors before matching them against discovered GPUs.
fn parse_override_selector(raw: &str) -> Option<GpuDeviceSelector> {
    let (kind, value) = raw.split_once(':')?;
    let value = value.trim();
    if value.is_empty() {
        return None;
    }

    match kind.trim().to_ascii_lowercase().as_str() {
        "uuid" => Some(GpuDeviceSelector::Uuid(value.to_string())),
        "pci" | "pcibus" | "pcibusid" => Some(GpuDeviceSelector::PciBusId(
            short_pci_address(value)?.to_owned(),
        )),
        "index" => value.parse().ok().map(GpuDeviceSelector::Index),
        _ => None,
    }
}

/// # Description:
///
/// Parses the action portion of an override entry.
fn parse_override_action(raw: &str) -> Option<GpuDeviceOverrideAction> {
    let action = raw.trim();
    if action.eq_ignore_ascii_case("disable") || action.eq_ignore_ascii_case("disabled") {
        return Some(GpuDeviceOverrideAction::Disable);
    }

    let rest = action.strip_prefix("id:")?;

    let trimmed = rest.trim();
    if trimmed.is_empty() {
        return None;
    }

    Some(GpuDeviceOverrideAction::OverrideId(trimmed.to_string()))
}

/// # Description:
///
/// Reports whether the host runtime is prepared to run NVIDIA GPU workloads so
/// the scheduler can avoid placing GPU tasks on misconfigured nodes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GpuRuntimeStatus {
    Ready,
    NotReady(&'static str),
}

impl GpuRuntimeStatus {
    /// # Description:
    ///
    /// Returns true when the runtime has the prerequisites to launch GPU-bound
    /// containers so callers can gate scheduling decisions.
    pub fn is_ready(self) -> bool {
        matches!(self, Self::Ready)
    }

    /// # Description:
    ///
    /// Provides a short explanation when GPU runtime prerequisites are missing
    /// to surface actionable diagnostics.
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::Ready => None,
            Self::NotReady(reason) => Some(reason),
        }
    }
}

/// # Description:
///
/// Checks the host operating system and NVIDIA tooling so GPU scheduling can
/// short-circuit when the runtime prerequisites are unavailable.
pub fn gpu_runtime_status() -> GpuRuntimeStatus {
    #[cfg(target_os = "linux")]
    {
        if nvidia_toolkit_present() {
            GpuRuntimeStatus::Ready
        } else {
            GpuRuntimeStatus::NotReady(
                "nvidia container toolkit not detected; install drivers and toolkit (see docs/gpu-setup.md)",
            )
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        GpuRuntimeStatus::NotReady(
            "gpu scheduling requires a Linux host with NVIDIA drivers and toolkit",
        )
    }
}

/// # Description:
///
/// Detects whether NVIDIA container runtime tooling is available on the host to
/// support GPU-enabled Docker workloads.
pub fn nvidia_toolkit_present() -> bool {
    let absolute_candidates = [
        "/usr/bin/nvidia-container-runtime",
        "/usr/bin/nvidia-container-cli",
        "/usr/bin/nvidia-container-toolkit",
        "/usr/local/bin/nvidia-container-runtime",
        "/usr/local/bin/nvidia-container-cli",
        "/usr/local/bin/nvidia-container-toolkit",
    ];

    if absolute_candidates
        .iter()
        .any(|path| Path::new(path).exists())
    {
        return true;
    }

    let Ok(path) = std::env::var("PATH") else {
        return false;
    };

    for dir in path.split(':') {
        for candidate in [
            "nvidia-container-runtime",
            "nvidia-container-cli",
            "nvidia-container-toolkit",
        ] {
            if Path::new(dir).join(candidate).exists() {
                return true;
            }
        }
    }

    false
}

/// Accept only full physical GPU UUIDs. NVIDIA also accepts indexes and
/// partial UUIDs whose meaning can change when the worker restarts.
pub(crate) fn nvidia_uuid(id: &str) -> Option<uuid::Uuid> {
    let value = id.strip_prefix("GPU-")?;
    if value.len() != uuid::fmt::Hyphenated::LENGTH {
        return None;
    }

    uuid::Uuid::try_parse(value).ok()
}

/// Firecracker IDs carry a host PCI address. Reserve this prefix so a Docker
/// override cannot make a container device look like a VFIO assignment.
pub(crate) const VFIO_PREFIX: &str = "vfio:";

/// Selects the device pool for placement, lease preparation and launch.
pub(crate) fn gpu_platform(device_id: &str) -> ExecutionPlatform {
    if device_id.starts_with(VFIO_PREFIX) {
        ExecutionPlatform::MicroVm
    } else {
        ExecutionPlatform::Oci
    }
}

/// A lease must supply exactly the requested number of distinct devices
/// that the selected runtime can attach. Check peer replies and saved retries.
pub(crate) fn valid_gpu_bindings(platform: ExecutionPlatform, count: u32, ids: &[String]) -> bool {
    if ids.len() != count as usize {
        return false;
    }

    let mut seen = std::collections::HashSet::with_capacity(ids.len());
    for id in ids {
        if id.is_empty() || gpu_platform(id) != platform || !seen.insert(id) {
            return false;
        }

        if let Some(address) = id.strip_prefix(VFIO_PREFIX)
            && !valid_pci_address(address)
        {
            return false;
        }
    }

    true
}

/// Keep each runtime's GPU capacity separate even when both run on one node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GpuPools<T> {
    pub oci: T,
    pub microvm: T,
}

impl<T> GpuPools<T> {
    /// Selects the inventory usable by the requested execution platform.
    pub fn for_platform(&self, platform: ExecutionPlatform) -> &T {
        match platform {
            ExecutionPlatform::Oci => &self.oci,
            ExecutionPlatform::MicroVm => &self.microvm,
        }
    }

    /// Charges a reservation only to the pool that can supply its devices.
    pub fn for_platform_mut(&mut self, platform: ExecutionPlatform) -> &mut T {
        match platform {
            ExecutionPlatform::Oci => &mut self.oci,
            ExecutionPlatform::MicroVm => &mut self.microvm,
        }
    }
}

/// A GPU's stable hardware properties. Missing measurements cannot satisfy a minimum.
#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuCapabilities {
    #[serde(
        default,
        rename = "memory",
        with = "memory",
        skip_serializing_if = "memory::unspecified"
    )]
    pub memory_bytes: u64,
    #[serde(
        default,
        deserialize_with = "read_model",
        skip_serializing_if = "String::is_empty"
    )]
    pub model: String,
    #[serde(default, skip_serializing_if = "ComputeCapability::is_unknown")]
    pub compute_capability: ComputeCapability,
}

impl GpuCapabilities {
    /// Compare all constraints against the same physical device.
    pub(crate) fn matches(&self, request: &GpuRequest) -> bool {
        if self.memory_bytes < request.min_memory_bytes
            || self.compute_capability < request.min_compute_capability
        {
            return false;
        }

        if request.model.is_empty() {
            return true;
        }

        // Match whole model names inside vendor descriptions such as
        // "NVIDIA H100 80GB HBM3". A request for A10 must never select an A100.
        let model = request.model.as_bytes();
        let name = self.model.as_bytes();
        name.windows(model.len())
            .enumerate()
            .any(|(start, candidate)| {
                let end = start + model.len();
                (start == 0 || !name[start - 1].is_ascii_alphanumeric())
                    && (end == name.len() || !name[end].is_ascii_alphanumeric())
                    && candidate.eq_ignore_ascii_case(model)
            })
    }
}

/// Free GPUs that are interchangeable for placement on one runtime.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct GpuCapacity {
    pub platform: ExecutionPlatform,
    pub capabilities: GpuCapabilities,
    pub count: u32,
}

impl GpuCapacity {
    /// Stop once enough devices match all requirements on the requested runtime.
    pub(crate) fn can_supply<'a>(
        groups: impl Iterator<Item = &'a Self>,
        platform: ExecutionPlatform,
        request: &GpuRequest,
    ) -> bool {
        let mut remaining = request.count;
        if remaining == 0 {
            return true;
        }

        for group in groups {
            if group.matches(platform, request) {
                if group.count >= remaining {
                    return true;
                }
                remaining -= group.count;
            }
        }

        false
    }

    /// Keep a runtime's devices separate even when both platforms report the same model.
    fn matches(&self, platform: ExecutionPlatform, request: &GpuRequest) -> bool {
        self.platform == platform && self.capabilities.matches(request)
    }
}

/// Return the four-digit domain form for matching Linux and NVML devices.
/// Only leading zeroes can be discarded without changing the PCI domain.
pub(crate) fn short_pci_address(address: &str) -> Option<&str> {
    let address = address.trim();
    let address = if address.len() == "00000000:00:00.0".len() {
        address.strip_prefix("0000")?
    } else {
        address
    };

    let (domain, rest) = address.split_once(':')?;
    let (bus, slot) = rest.split_once(':')?;
    let (device, function) = slot.split_once('.')?;
    let hex = |value: &str, width| {
        value.len() == width && value.bytes().all(|byte| byte.is_ascii_hexdigit())
    };

    let valid = hex(domain, 4)
        && hex(bus, 2)
        && hex(device, 2)
        && device <= "1f"
        && matches!(function.as_bytes(), [b'0'..=b'7']);

    valid.then_some(address)
}

/// Require canonical lowercase Linux addresses before using them as path components.
pub(crate) fn valid_pci_address(address: &str) -> bool {
    short_pci_address(address) == Some(address)
        && !address.bytes().any(|byte| byte.is_ascii_uppercase())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExecutionPlatform::Oci;

    /// Describe the interchangeable cards a worker can advertise in one group.
    fn gpu_group(model: &str, memory_gib: u64, compute: &str, count: u32) -> GpuCapacity {
        GpuCapacity {
            platform: Oci,
            capabilities: GpuCapabilities {
                model: model.into(),
                memory_bytes: memory_gib << 30,
                compute_capability: compute.parse().unwrap(),
            },
            count,
        }
    }

    /// Freeing each RTX requires moving a compute request to the L40S and
    /// a memory request from the L40S to the A100. Probing must consume nothing.
    #[test]
    fn remote_gpu_groups_support_chained_substitutions() {
        let groups = [
            gpu_group("RTX 4090", 24, "8.9", 2),
            gpu_group("L40S", 48, "8.9", 2),
            gpu_group("A100", 80, "8.0", 2),
        ];
        let mut inventory = GpuInventory::<()>::remote(groups.into_iter());
        let compute = GpuRequest {
            count: 2,
            min_compute_capability: "8.9".parse().unwrap(),
            ..Default::default()
        };
        let memory = GpuRequest {
            count: 2,
            min_memory_bytes: 40 << 30,
            ..Default::default()
        };
        let graphics = GpuRequest {
            count: 1,
            model: "RTX".into(),
            ..Default::default()
        };

        assert!(inventory.allocate(Oci, &compute));
        assert!(inventory.allocate(Oci, &memory));
        assert!(inventory.can_supply(Oci, &graphics));
        assert_eq!(inventory.counts().oci, 2);

        assert!(inventory.allocate(Oci, &graphics));
        assert!(inventory.allocate(Oci, &graphics));
        assert_eq!(inventory.counts().oci, 0);
        assert!(!inventory.can_supply(Oci, &graphics));
    }

    /// Only one RTX can be freed. A failed request for both must leave
    /// the first request with its original devices and the L40S available.
    #[test]
    fn failed_multi_gpu_match_discards_partial_substitutions() {
        let rtx = gpu_group("RTX 4090", 24, "8.9", 2);
        let l40s = gpu_group("L40S", 48, "8.9", 1);
        let a100 = gpu_group("A100", 80, "8.0", 1);
        let devices = [
            ("rtx-1", &rtx),
            ("rtx-2", &rtx),
            ("l40s", &l40s),
            ("a100", &a100),
        ];
        let mut inventory = GpuInventory::local(
            devices
                .into_iter()
                .map(|(id, group)| (id, &group.capabilities, id)),
        );
        let compute = GpuRequest {
            count: 2,
            min_compute_capability: "8.9".parse().unwrap(),
            ..Default::default()
        };
        let graphics = GpuRequest {
            count: 2,
            model: "RTX".into(),
            ..Default::default()
        };

        assert!(inventory.allocate(Oci, &compute));
        assert!(!inventory.allocate(Oci, &graphics));

        assert_eq!(inventory.counts().oci, 2);
        assert_eq!(inventory.into_bindings(), [["rtx-1", "rtx-2"]]);
    }

    /// A PCI override must apply to the same card whether the operator or
    /// the driver uses the longer NVML domain.
    #[test]
    fn pci_overrides_match_linux_and_nvml_addresses() {
        let overrides = parse_gpu_device_overrides(
            "pci:0000:81:00.0=id:inference;
             pcibus:0000000A:AB:1F.7=disable;
             index:0=id:fallback",
        );
        let action = |address| {
            gpu_device_override_for(None, address, 0, &overrides).map(|entry| &entry.action)
        };

        for address in ["0000:81:00.0", "00000000:81:00.0"] {
            assert_eq!(
                action(Some(address)),
                Some(&GpuDeviceOverrideAction::OverrideId("inference".into())),
                "expected the configured scheduler ID for {address}"
            );
        }

        for address in ["000a:ab:1f.7", "0000000A:AB:1F.7"] {
            assert_eq!(
                action(Some(address)),
                Some(&GpuDeviceOverrideAction::Disable),
                "expected the PCI rule to disable {address} before the index rule"
            );
        }

        for address in [
            None,
            Some("0001:81:00.0"),
            Some("0000:81:00.1"),
            Some("00010000:81:00.0"),
        ] {
            assert_eq!(
                action(address),
                Some(&GpuDeviceOverrideAction::OverrideId("fallback".into())),
                "expected the index rule for an unrelated or absent address {address:?}"
            );
        }
    }

    /// Reject malformed addresses so the override parser can report the
    /// bad rule before the worker advertises its GPUs.
    #[test]
    fn pci_overrides_reject_invalid_addresses() {
        for (case, address) in [
            ("domain overflow", "00010000:81:00.0"),
            ("missing domain", "81:00.0"),
            ("invalid bus", "0000:zz:00.0"),
            ("device out of range", "0000:81:20.0"),
            ("function out of range", "0000:81:00.8"),
        ] {
            let rule = format!("pcibusid:{address}=disable");
            assert!(
                parse_gpu_device_override(&rule).is_none(),
                "{case} accepted {address}"
            );
        }
    }

    /// A peer or retry cannot supply extra devices, repeat one GPU or swap runtimes.
    #[test]
    fn gpu_bindings_match_the_exact_request() {
        let docker = "GPU-docker".to_owned();
        let vm = "vfio:0000:ab:00.0".to_owned();
        let one = std::slice::from_ref(&vm);

        assert!(valid_gpu_bindings(ExecutionPlatform::MicroVm, 1, one));
        assert!(!valid_gpu_bindings(ExecutionPlatform::Oci, 1, one));
        assert!(!valid_gpu_bindings(ExecutionPlatform::MicroVm, 0, one));
        assert!(!valid_gpu_bindings(ExecutionPlatform::MicroVm, 2, one));
        assert!(!valid_gpu_bindings(
            ExecutionPlatform::MicroVm,
            2,
            &[vm.clone(), vm]
        ));
        assert!(!valid_gpu_bindings(
            ExecutionPlatform::MicroVm,
            1,
            &[docker]
        ));
        assert!(!valid_gpu_bindings(
            ExecutionPlatform::MicroVm,
            1,
            &["vfio:unknown".into()]
        ));
    }
}
