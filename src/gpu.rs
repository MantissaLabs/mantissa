use std::path::Path;

use tracing::warn;

use crate::config;
use crate::workload::model::ExecutionPlatform;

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

/// # Description:
///
/// Returns the first override that matches the supplied GPU identity fields.
pub fn gpu_device_override_for<'a>(
    uuid: Option<&str>,
    pci_bus_id: Option<&str>,
    index: u32,
    overrides: &'a [GpuDeviceOverride],
) -> Option<&'a GpuDeviceOverride> {
    overrides
        .iter()
        .find(|entry| selector_matches_device(&entry.selector, uuid, pci_bus_id, index))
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

/// # Description:
///
/// Parses the selector portion of an override entry.
fn parse_override_selector(raw: &str) -> Option<GpuDeviceSelector> {
    let (kind_raw, value_raw) = raw.split_once(':')?;
    let kind = kind_raw.trim().to_ascii_lowercase();
    let value = value_raw.trim();
    if value.is_empty() {
        return None;
    }

    match kind.as_str() {
        "uuid" => Some(GpuDeviceSelector::Uuid(value.to_string())),
        "pci" | "pcibus" | "pcibusid" => Some(GpuDeviceSelector::PciBusId(value.to_string())),
        "index" => value.parse::<u32>().ok().map(GpuDeviceSelector::Index),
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
/// Checks whether a selector matches the provided GPU identity fields.
fn selector_matches_device(
    selector: &GpuDeviceSelector,
    uuid: Option<&str>,
    pci_bus_id: Option<&str>,
    index: u32,
) -> bool {
    match selector {
        GpuDeviceSelector::Uuid(value) => uuid
            .map(|candidate| candidate.eq_ignore_ascii_case(value))
            .unwrap_or(false),
        GpuDeviceSelector::PciBusId(value) => pci_bus_id
            .map(|candidate| candidate.eq_ignore_ascii_case(value))
            .unwrap_or(false),
        GpuDeviceSelector::Index(value) => *value == index,
    }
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

/// Accept canonical Linux PCI addresses before using them as path components.
pub(crate) fn valid_pci_address(address: &str) -> bool {
    let mut fields = address.split(':');
    let (Some(domain), Some(bus), Some(slot), None) =
        (fields.next(), fields.next(), fields.next(), fields.next())
    else {
        return false;
    };
    let Some((device, function)) = slot.split_once('.') else {
        return false;
    };

    let hex = |value: &str, width| {
        value.len() == width
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    };
    hex(domain, 4)
        && hex(bus, 2)
        && hex(device, 2)
        && device <= "1f"
        && matches!(function.as_bytes(), [b'0'..=b'7'])
}

#[cfg(test)]
mod tests {
    use super::*;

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
