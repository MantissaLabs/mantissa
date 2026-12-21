use std::borrow::Cow;
use std::collections::{HashMap, HashSet};

use tracing::warn;

use super::reservations::ReleaseMode;
use super::state::SchedulerState;
use super::{
    GpuDevice, GpuDeviceReservation, GpuDeviceSpec, GpuDeviceState, Scheduler, SchedulerError,
};
use crate::gpu::{VFIO_PREFIX, valid_pci_address};
use crate::runtime::set::RuntimeSet;

/// Check the devices selected for release while new launches are excluded.
/// A launch can finish during this check, so read temporary claims before
/// looking for the resulting containers in Docker.
pub(super) async fn retained_gpus<'a>(
    runtimes: Option<&RuntimeSet>,
    devices: impl Iterator<Item = &'a GpuDevice>,
    mode: ReleaseMode,
) -> Result<HashSet<&'a str>, SchedulerError> {
    let mut retained = HashSet::new();
    let Some(runtimes) = runtimes else {
        return Ok(retained);
    };

    let mut cards = Vec::new();
    for device in devices {
        if runtimes
            .owns_gpu(&device.device_id)
            .map_err(SchedulerError::RuntimeOwnership)?
        {
            retained.insert(device.device_id.as_str());
        } else if let Some(uuid) = &device.uuid {
            cards.push((device.device_id.as_str(), uuid));
        }
    }

    if cards.is_empty() {
        return Ok(retained);
    }

    let attached = match runtimes.attached_gpu_uuids().await {
        Ok(attached) => attached,
        Err(error) if mode == ReleaseMode::SkipOwned => {
            // Docker cannot confirm these cards are idle. Slots and VFIO
            // devices have separate ownership checks and can still be freed.
            warn!(target: "scheduler", %error, "retaining GPUs until Docker inventory recovers");
            retained.extend(cards.into_iter().map(|(id, _)| id));
            return Ok(retained);
        }
        Err(error) => return Err(SchedulerError::RuntimeOwnership(error)),
    };

    for (id, uuid) in cards {
        if attached.contains(uuid) {
            retained.insert(id);
        }
    }

    Ok(retained)
}

/// Match NVML PCI addresses with eight domain digits to Linux PCI addresses
/// so a driver change cannot give a second lease to the same PCI function.
fn pci_address(device: &GpuDevice) -> Option<String> {
    let address = device
        .device_id
        .strip_prefix(VFIO_PREFIX)
        .or(device.pci_bus_id.as_deref())?;
    let address = address.trim();
    let address = if address.len() == "00000000:00:00.0".len() {
        address.strip_prefix("0000")?
    } else {
        address
    };
    let address = address.to_ascii_lowercase();

    valid_pci_address(&address).then_some(address)
}

/// Build one inventory with at most one runtime binding per physical GPU.
/// Verified VFIO bindings take precedence over stale NVML observations.
pub(super) fn inventory(specs: impl IntoIterator<Item = GpuDeviceSpec>) -> Vec<GpuDevice> {
    let mut devices: Vec<_> = specs
        .into_iter()
        .map(|spec| GpuDevice {
            device_id: spec.device_id,
            index: spec.index,
            uuid: spec.uuid,
            pci_bus_id: spec.pci_bus_id,
            capabilities: spec.capabilities,
            state: GpuDeviceState::Free,
        })
        .collect();
    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    devices.dedup_by(|a, b| {
        if a.device_id != b.device_id {
            return false;
        }

        warn!(target: "scheduler", id = a.device_id, index = a.index, "excluding duplicate GPU ID");
        true
    });

    let mut addresses = HashSet::new();
    for device in &devices {
        if let Some(address) = device.device_id.strip_prefix(VFIO_PREFIX) {
            addresses.insert(address.to_owned());
        }
    }

    let mixed = !addresses.is_empty();
    let mut uuids = HashSet::new();
    devices.retain(|device| {
        if device.device_id.starts_with(VFIO_PREFIX) {
            return true;
        }

        if let Some(uuid) = &device.uuid
            && !uuids.insert(uuid.clone())
        {
            warn!(target: "scheduler", "excluding duplicate Docker GPU {uuid}");
            return false;
        }

        let unique = pci_address(device).map_or(!mixed, |address| addresses.insert(address));
        if !unique {
            warn!(target: "scheduler", "excluding GPU {} without a unique PCI address", device.device_id);
        }

        unique
    });

    devices
}

/// Preserve leases and reservations until their owners release them. A PCI
/// function with a new driver can only appear under its new ID after release.
/// Return true when the scheduler must retry a change after release.
fn reconcile(devices: &mut Vec<GpuDevice>, detected: &[GpuDevice]) -> bool {
    devices.retain(|device| device.state != GpuDeviceState::Free);

    let mut held = HashMap::new();
    let mut addresses = HashSet::new();
    let mut uuids = HashSet::new();
    let mut unknown_address = false;
    let mut holds_vfio = false;
    for (index, device) in devices.iter_mut().enumerate() {
        // Keep ownership even when discovery lost the device, but never
        // approve a new launch using capabilities from an earlier boot.
        device.capabilities = Default::default();
        if let Some(uuid) = &device.uuid {
            uuids.insert(uuid.clone());
        }

        let address = pci_address(device);
        held.insert(device.device_id.clone(), (index, address.clone()));
        holds_vfio |= device.device_id.starts_with(VFIO_PREFIX);
        match address {
            Some(address) => {
                addresses.insert(address);
            }
            None => unknown_address = true,
        }
    }

    let mut retained = 0;
    for device in detected {
        let address = pci_address(device);
        if let Some((index, previous)) = held.get(&device.device_id) {
            // A lease can outlive a driver or inventory change. Refresh its
            // capabilities before another launch or a later release.
            if previous == &address && devices[*index].uuid == device.uuid {
                devices[*index]
                    .capabilities
                    .clone_from(&device.capabilities);
                retained += 1;
            }
            continue;
        }

        // A card can move to another slot and acquire a new scheduler alias
        // while a saved reservation still owns its UUID.
        if device
            .uuid
            .as_ref()
            .is_some_and(|uuid| uuids.contains(uuid))
        {
            continue;
        }

        // If a saved Docker reservation lacks PCI information, wait for
        // cleanup before offering any card that may have moved to VFIO.
        if unknown_address && device.device_id.starts_with(VFIO_PREFIX) {
            continue;
        }

        if address.map_or(holds_vfio, |address| addresses.contains(&address)) {
            continue;
        }

        devices.push(device.clone());
    }

    devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    retained != held.len() || devices.len() != detected.len()
}

/// Keep the PCI address reserved even when a worker removed the device
/// from its allowlist while the owning VM was still running.
fn retained_device(id: String, detected: &[GpuDevice]) -> GpuDevice {
    if let Ok(index) = detected.binary_search_by(|device| device.device_id.cmp(&id)) {
        return detected[index].clone();
    }

    GpuDevice {
        pci_bus_id: id.strip_prefix(VFIO_PREFIX).map(str::to_owned),
        device_id: id,
        capabilities: Default::default(),
        index: 0,
        uuid: None,
        state: GpuDeviceState::Free,
    }
}

impl Scheduler {
    /// Rebuild the worker inventory before advertising capacity. A surviving
    /// VM can still own a GPU even if the scheduler lost its reservation.
    pub(super) fn restore_gpu_devices(
        &self,
        devices: &mut Vec<GpuDevice>,
        detected: &[GpuDevice],
    ) -> Result<(), SchedulerError> {
        let owners = match self.runtime_set.read().as_ref() {
            Some(runtimes) => runtimes
                .recovered_gpu_owners()
                .map_err(SchedulerError::RuntimeOwnership)?,
            None => Default::default(),
        };

        if !owners.is_empty() {
            let saved = SchedulerState::build_gpu_index(devices);
            let owner = self.store_key.to_uuid();

            for (id, task) in owners {
                let device = match saved.get(&id) {
                    Some(&index) => &mut devices[index],
                    None => devices.push_mut(retained_device(id, detected)),
                };

                // Keep the admission group when the saved reservation still
                // belongs to the VM so late cancellation can identify it.
                if matches!(&device.state, GpuDeviceState::Reserved(saved)
                    if saved.owner == owner && saved.task_id == Some(task))
                {
                    continue;
                }

                device.state = GpuDeviceState::Reserved(GpuDeviceReservation {
                    owner,
                    task_id: Some(task),
                    group_id: None,
                });
            }
        }

        let deferred = reconcile(devices, detected);
        *self.deferred_gpu_inventory.write() = deferred.then(|| detected.to_vec());

        Ok(())
    }

    /// Apply driver changes delayed by a recovered GPU reservation within the
    /// same snapshot update that releases or expires the old binding.
    pub(super) fn refresh_gpu_devices(&self, devices: &mut Vec<GpuDevice>) {
        if let Some(detected) = self.deferred_gpu_inventory.read().as_deref() {
            reconcile(devices, detected);
        }
    }

    /// Exact requests use snapshot offsets. Rebuild them if expiring a lease
    /// could have replaced its former GPU ID or changed the order of devices.
    pub(super) fn gpu_index_after_expiry<'a>(
        &self,
        devices: &mut Vec<GpuDevice>,
        current: &'a SchedulerState,
    ) -> Cow<'a, HashMap<String, usize>> {
        if let Some(detected) = self.deferred_gpu_inventory.read().as_deref() {
            reconcile(devices, detected);
            return Cow::Owned(SchedulerState::build_gpu_index(devices));
        }

        Cow::Borrowed(&current.gpu_index)
    }
}
