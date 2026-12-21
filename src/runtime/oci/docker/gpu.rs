//! Keep Docker's device request, NVIDIA runtime settings and sandbox grants
//! tied to the same worker reservation.

use std::collections::{HashMap, HashSet};

use bollard::models::DeviceRequest;
use mantissa_sandbox_policy::NvidiaComputeDevices;

use crate::runtime::types::{RuntimeError, RuntimeResult, RuntimeSandboxPolicy};

pub(super) const GPU_ASSIGNED_LABEL: &str = "mantissa.gpu_assigned";
pub(super) const GPU_UUIDS_LABEL: &str = "mantissa.gpu_uuids";

/// Reject reuse when a container's original GPU request differs from the
/// new reservation. Docker keeps the original devices on restart.
pub(crate) fn verify_gpu_binding(
    labels: &HashMap<String, String>,
    ids: &[String],
) -> RuntimeResult<()> {
    let assigned = labels
        .get(GPU_ASSIGNED_LABEL)
        .is_some_and(|flag| flag == "true");
    let same_devices = if assigned {
        labels
            .get(GPU_UUIDS_LABEL)
            .is_some_and(|saved| saved.split(',').eq(ids))
    } else {
        ids.is_empty()
    };

    if !same_devices {
        return Err(RuntimeError::OperationFailed(
            "existing container has different GPU bindings".into(),
        ));
    }

    Ok(())
}

/// Record the binding on both the check and workload containers so cleanup
/// can find them after a restart. Override any GPU claim from a CPU image.
pub(super) fn set_labels(labels: &mut HashMap<String, String>, requests: Option<&[DeviceRequest]>) {
    let ids = requests
        .and_then(|requests| requests.first())
        .and_then(|request| request.device_ids.as_ref());

    labels.insert(GPU_ASSIGNED_LABEL.into(), ids.is_some().to_string());
    if let Some(ids) = ids {
        labels.insert(GPU_UUIDS_LABEL.into(), ids.join(","));
    }
}

/// Override image defaults even for CPU workloads. A CUDA image can request
/// all cards when Docker uses the NVIDIA runtime by default.
pub(super) async fn configure(
    ids: Vec<String>,
    env: &mut Vec<String>,
    policy: Option<&mut RuntimeSandboxPolicy>,
) -> RuntimeResult<Option<Vec<DeviceRequest>>> {
    validate_ids(&ids)?;
    set_environment(env, &ids);

    if ids.is_empty() {
        return Ok(None);
    }

    if let Some(policy) = policy {
        let devices = sandbox_devices(ids.clone()).await?;
        devices.grant_access(policy);
    }

    Ok(Some(vec![DeviceRequest {
        driver: Some("nvidia".into()),
        device_ids: Some(ids),
        capabilities: Some(vec![vec!["gpu".into(), "compute".into(), "utility".into()]]),
        ..Default::default()
    }]))
}

/// Keep each reservation bound to one card. The toolkit also accepts
/// selectors such as "all" and comma-separated lists in its environment.
fn validate_ids(ids: &[String]) -> RuntimeResult<()> {
    let mut seen = HashSet::with_capacity(ids.len());
    for id in ids {
        let uuid = crate::gpu::nvidia_uuid(id).ok_or_else(|| {
            RuntimeError::OperationFailed(format!("invalid Docker GPU UUID {id}"))
        })?;

        if !seen.insert(uuid) {
            return Err(RuntimeError::OperationFailed(format!(
                "duplicate Docker GPU UUID {id}"
            )));
        }
    }

    Ok(())
}

/// Remove every caller-supplied selector before Docker merges image defaults.
/// A whole GPU reservation grants neither MIG management nor IMEX channels.
fn set_environment(env: &mut Vec<String>, ids: &[String]) {
    const EXTRA_DEVICES: [&str; 3] = [
        "NVIDIA_MIG_CONFIG_DEVICES",
        "NVIDIA_MIG_MONITOR_DEVICES",
        "NVIDIA_IMEX_CHANNELS",
    ];

    env.retain(|entry| {
        let name = entry.split('=').next().unwrap_or_default();
        !matches!(
            name,
            "NVIDIA_VISIBLE_DEVICES" | "NVIDIA_DRIVER_CAPABILITIES"
        ) && !EXTRA_DEVICES.contains(&name)
    });

    // Bare names tell Docker to omit these variables even when the image sets them.
    env.extend(EXTRA_DEVICES.map(String::from));
    if ids.is_empty() {
        env.push("NVIDIA_VISIBLE_DEVICES=void".into());
        env.push("NVIDIA_DRIVER_CAPABILITIES".into());
    } else {
        env.push(format!("NVIDIA_VISIBLE_DEVICES={}", ids.join(",")));
        env.push("NVIDIA_DRIVER_CAPABILITIES=compute,utility".into());
    }
}

/// Query the driver at launch because device minors can change between boots.
/// NVML calls can block while the driver initializes a card.
#[cfg(target_os = "linux")]
async fn sandbox_devices(ids: Vec<String>) -> RuntimeResult<NvidiaComputeDevices> {
    tokio::task::spawn_blocking(move || {
        let nvml = nvml_wrapper::Nvml::init()
            .map_err(|error| RuntimeError::OperationFailed(format!("initialize NVML: {error}")))?;

        resolve_devices(&ids, |id| {
            let device = nvml.device_by_uuid(id)?;
            Ok((device.uuid()?, device.minor_number()?))
        })
    })
    .await
    .map_err(|error| RuntimeError::OperationFailed(format!("query Docker GPU devices: {error}")))?
}

/// Docker sandboxing needs a local Linux driver to verify the assigned cards.
#[cfg(not(target_os = "linux"))]
async fn sandbox_devices(_ids: Vec<String>) -> RuntimeResult<NvidiaComputeDevices> {
    Err(RuntimeError::OperationFailed(
        "sandboxed Docker GPUs require Linux and NVML".into(),
    ))
}

/// Require a distinct physical device for every full UUID. A partial lookup
/// or repeated minor must never grant a different set of cards than Docker.
#[cfg(any(target_os = "linux", test))]
fn resolve_devices(
    ids: &[String],
    mut lookup: impl FnMut(&str) -> anyhow::Result<(String, u32)>,
) -> RuntimeResult<NvidiaComputeDevices> {
    let mut seen = HashSet::with_capacity(ids.len());
    let mut minors = Vec::with_capacity(ids.len());
    for id in ids {
        let (uuid, minor) = lookup(id).map_err(|error| {
            RuntimeError::OperationFailed(format!("resolve sandboxed GPU {id}: {error}"))
        })?;
        if uuid != *id || !uuid.starts_with("GPU-") {
            return Err(RuntimeError::OperationFailed(format!(
                "sandboxed GPU {id} does not match the physical device UUID"
            )));
        }

        if minor >= 255 || !seen.insert(minor) {
            return Err(RuntimeError::OperationFailed(format!(
                "invalid or duplicate NVIDIA device minor {minor} for GPU {id}"
            )));
        }

        minors.push(minor);
    }

    Ok(NvidiaComputeDevices::from_minors(&minors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mantissa_sandbox_policy::{
        RuntimeSandboxAccessMode, RuntimeSandboxNetworkMode, RuntimeSandboxPathRule,
    };

    /// A caller cannot widen a device request through duplicate variables,
    /// extra device types or driver capabilities.
    #[tokio::test]
    async fn docker_uses_one_gpu_assignment_for_the_toolkit_and_device_request() {
        let ids = vec![
            format!("GPU-{}", uuid::Uuid::new_v4()),
            format!("GPU-{}", uuid::Uuid::new_v4()),
        ];
        let mut env = vec![
            "NVIDIA_VISIBLE_DEVICES=all".into(),
            "NVIDIA_VISIBLE_DEVICES".into(),
            "NVIDIA_VISIBLE_DEVICES=0".into(),
            "NVIDIA_DRIVER_CAPABILITIES=all".into(),
            "NVIDIA_IMEX_CHANNELS=1".into(),
            "NVIDIA_MIG_CONFIG_DEVICES=all".into(),
            "NVIDIA_MIG_MONITOR_DEVICES=all".into(),
            "NVIDIA_REQUIRE_CUDA=cuda>=12".into(),
            "CUDA_VISIBLE_DEVICES=1".into(),
        ];

        let requests = configure(ids.clone(), &mut env, None)
            .await
            .expect("valid GPU assignment")
            .expect("missing Docker device request");

        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].driver.as_deref(), Some("nvidia"));
        assert_eq!(requests[0].device_ids.as_ref(), Some(&ids));
        assert_eq!(
            requests[0].capabilities.as_deref().unwrap(),
            [vec!["gpu", "compute", "utility"]]
        );
        assert_eq!(
            env,
            [
                "NVIDIA_REQUIRE_CUDA=cuda>=12",
                "CUDA_VISIBLE_DEVICES=1",
                "NVIDIA_MIG_CONFIG_DEVICES",
                "NVIDIA_MIG_MONITOR_DEVICES",
                "NVIDIA_IMEX_CHANNELS",
                &format!("NVIDIA_VISIBLE_DEVICES={}", ids.join(",")),
                "NVIDIA_DRIVER_CAPABILITIES=compute,utility",
            ]
        );

        let mut labels = HashMap::new();
        set_labels(&mut labels, Some(&requests));

        verify_gpu_binding(&labels, &ids).expect("reuse the same cards");
        assert!(
            verify_gpu_binding(&labels, &ids[..1]).is_err(),
            "reused an extra card"
        );
        assert!(
            verify_gpu_binding(&labels, &[]).is_err(),
            "CPU task inherited GPUs"
        );

        set_labels(&mut labels, None);
        assert!(
            verify_gpu_binding(&labels, &ids).is_err(),
            "reused a CPU container"
        );
        verify_gpu_binding(&labels, &[]).expect("ignore an image's GPU label");
    }

    /// The sandbox grants sparse driver minors and leaves other card
    /// reports, host device directories and network access out of the grant.
    #[test]
    fn docker_gpu_policy_uses_driver_minors() {
        let ids = ["GPU-abc".into(), "GPU-def".into()];
        let mut policy = RuntimeSandboxPolicy {
            network: RuntimeSandboxNetworkMode::Blocked,
            ..Default::default()
        };

        let devices = resolve_devices(&ids, |id| {
            let minor = if id == "GPU-abc" { 7 } else { 2 };
            Ok((id.into(), minor))
        })
        .expect("resolve both cards");
        devices.grant_access(&mut policy);

        let read_write = RuntimeSandboxAccessMode::ReadWrite;
        let read = RuntimeSandboxAccessMode::Read;
        assert_eq!(policy.network, RuntimeSandboxNetworkMode::Blocked);
        assert_eq!(
            policy.filesystem,
            [
                RuntimeSandboxPathRule::file("/dev/nvidia7", read_write),
                RuntimeSandboxPathRule::file("/dev/nvidia2", read_write),
                RuntimeSandboxPathRule::file("/dev/nvidiactl", read_write),
                RuntimeSandboxPathRule::file("/dev/nvidia-uvm", read_write),
                RuntimeSandboxPathRule::file("/proc/driver/nvidia/params", read),
                RuntimeSandboxPathRule::file("/proc/devices", read),
            ]
        );
    }

    /// Each scheduler binding must resolve to one distinct physical card.
    #[test]
    fn docker_rejects_ambiguous_or_missing_gpus() {
        for invalid in [
            "all",
            "0",
            "0,1",
            "GPU-abc",
            "GPU-abc,GPU-def",
            "vfio:0000:01:00.0",
            "",
        ] {
            assert!(
                validate_ids(&[invalid.into()]).is_err(),
                "accepted {invalid:?}"
            );
        }

        let uuid = format!("GPU-{}", uuid::Uuid::new_v4());
        assert!(
            validate_ids(&[uuid.clone(), uuid]).is_err(),
            "accepted a repeated card"
        );

        let ids = ["GPU-abc".into(), "GPU-def".into()];
        assert!(
            resolve_devices(&ids, |_| anyhow::bail!("GPU disappeared")).is_err(),
            "ignored a failed NVML lookup"
        );
        assert!(
            resolve_devices(&ids, |_| Ok(("GPU-abcd".into(), 7))).is_err(),
            "accepted a partial UUID"
        );
        assert!(
            resolve_devices(&ids, |id| Ok((id.into(), 7))).is_err(),
            "granted one card twice"
        );
        assert!(
            resolve_devices(&ids, |id| Ok((id.into(), 255))).is_err(),
            "accepted the control device as a card"
        );
    }
}
