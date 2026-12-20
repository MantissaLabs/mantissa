use std::collections::HashSet;
use std::sync::Arc;

use tracing::warn;

use crate::gpu::{
    GpuDeviceOverrideAction, VFIO_PREFIX, gpu_device_override_for, read_gpu_device_overrides,
};

use super::state::{SchedulerState, ptr_eq_option};
use super::{
    GpuDeviceSpec, ResourceSlot, Scheduler, SchedulerError, SchedulerSnapshot, SlotCapacity,
    SlotSpec, SlotState,
};

impl Scheduler {
    /// Initializes slot-only schedulers (legacy path) by delegating to `init_resources`.
    #[allow(dead_code)]
    pub async fn init_slots<I>(&self, slots: I) -> Result<SchedulerSnapshot, SchedulerError>
    where
        I: IntoIterator<Item = SlotSpec>,
    {
        self.init_resources(slots, Vec::new()).await
    }

    /// Initializes scheduler resources (slots and GPU devices) from the provided specs.
    pub async fn init_resources<I, G>(
        &self,
        slots: I,
        gpu_devices: G,
    ) -> Result<SchedulerSnapshot, SchedulerError>
    where
        I: IntoIterator<Item = SlotSpec>,
        G: IntoIterator<Item = GpuDeviceSpec>,
    {
        let state_guard = self.lock_recovered_state().await?;
        let current = self.state.load_full();
        if let Some(current) = current.as_ref() {
            return Err(SchedulerError::AlreadyInitialized {
                snapshot: current.snapshot.clone(),
            });
        }

        let mut specs: Vec<SlotSpec> = slots.into_iter().collect();
        specs.sort_by_key(|spec| spec.slot_id);
        specs.dedup_by(|a, b| a.slot_id == b.slot_id);

        let slots: Vec<ResourceSlot> = specs
            .into_iter()
            .map(|spec| ResourceSlot {
                slot_id: spec.slot_id,
                capacity: spec.capacity,
                state: SlotState::Free,
            })
            .collect();

        let detected = super::gpus::inventory(gpu_devices);
        let mut gpu_devices = Vec::new();
        self.restore_gpu_devices(&mut gpu_devices, &detected)?;

        let snapshot = SchedulerSnapshot {
            version: 0,
            slots,
            gpu_devices,
        };

        let state_arc = Arc::new(SchedulerState::new(snapshot.clone()));

        let prev = self
            .state
            .compare_and_swap(&None::<Arc<SchedulerState>>, Some(state_arc.clone()));

        if let Some(existing) = prev.as_ref() {
            // Another thread won the race to initialise the scheduler; reuse its snapshot.
            return Err(SchedulerError::AlreadyInitialized {
                snapshot: existing.snapshot.clone(),
            });
        }

        if let Err(e) = self.persist_snapshot(snapshot.clone()).await {
            let _ = self.state.compare_and_swap(&Some(state_arc.clone()), None);
            return Err(SchedulerError::Store(e));
        }

        drop(state_guard);
        self.publish_digest_from_snapshot(&snapshot).await;
        Ok(snapshot)
    }

    /// Compute the same workload budget for new slots and slots restored after restart.
    fn workload_capacity(
        node: &crate::node::Node,
        config: crate::config::RuntimeSchedulerConfig,
    ) -> SlotCapacity {
        let info = &node.system_info.info;
        let logical_cpus = info
            .cpu_info
            .as_ref()
            .map(|cpu| cpu.num_logical_cpus.max(1) as u64)
            .unwrap_or(1);
        let memory = info.mem_info.as_ref().map(|mem| mem.total).unwrap_or(0);

        SlotCapacity::new(
            (logical_cpus * 1_000).saturating_sub(config.reserved_cpu_millis),
            memory.saturating_sub(config.reserved_memory_bytes),
        )
    }

    /// Check whether the node can prepare VM disks without taking CPU or
    /// memory already promised to workloads before the daemon restarted.
    pub(crate) fn can_reserve_preparation(
        &self,
        node: &crate::node::Node,
        config: crate::config::RuntimeSchedulerConfig,
    ) -> bool {
        let capacity = Self::workload_capacity(node, config);
        if capacity.cpu_millis == 0 || capacity.memory_bytes == 0 {
            return false;
        }

        self.state.load().as_ref().is_none_or(|state| {
            let occupied = occupied_capacity(&state.snapshot.slots);
            occupied.cpu_millis <= capacity.cpu_millis
                && occupied.memory_bytes <= capacity.memory_bytes
        })
    }

    /// Divide the node's CPU and memory among slots after setting aside system reserves.
    pub fn derive_slot_specs(
        node: &crate::node::Node,
        runtime_config: crate::config::RuntimeSchedulerConfig,
    ) -> Vec<SlotSpec> {
        let capacity = Self::workload_capacity(node, runtime_config);
        let allocatable_cpu_millis = capacity.cpu_millis;
        let allocatable_memory = capacity.memory_bytes;
        let target_slot_cpu_millis = runtime_config.target_slot_cpu_millis.max(1);
        let target_slot_memory_bytes = runtime_config.target_slot_memory_bytes.max(1);
        let max_slots = runtime_config
            .max_slots
            .clamp(1, crate::config::SCHEDULER_MAX_SLOT_COUNT);

        let cpu_slot_count = if allocatable_cpu_millis > 0 {
            allocatable_cpu_millis
                .div_ceil(target_slot_cpu_millis)
                .max(1)
        } else {
            0
        };
        let memory_slot_count = if allocatable_memory > 0 {
            allocatable_memory.div_ceil(target_slot_memory_bytes).max(1)
        } else {
            0
        };

        let mut slot_count = cpu_slot_count.max(memory_slot_count);
        if slot_count == 0 {
            return Vec::new();
        }

        slot_count = slot_count.min(max_slots);
        if allocatable_cpu_millis > 0 {
            slot_count = slot_count.min(allocatable_cpu_millis);
        }
        if allocatable_memory > 0 {
            slot_count = slot_count.min(allocatable_memory);
        }
        if slot_count == 0 {
            return Vec::new();
        }

        let mut specs = Vec::with_capacity(slot_count as usize);
        for slot_idx in 0..slot_count {
            specs.push(SlotSpec::new(
                slot_idx,
                SlotCapacity::new(
                    Self::split_even_capacity(allocatable_cpu_millis, slot_idx, slot_count),
                    Self::split_even_capacity(allocatable_memory, slot_idx, slot_count),
                ),
            ));
        }

        specs
    }

    /// Splits one scalar resource into nearly equal per-slot chunks while preserving the total.
    fn split_even_capacity(total: u64, slot_idx: u64, slot_count: u64) -> u64 {
        if total == 0 || slot_count == 0 {
            return 0;
        }

        let base = total / slot_count;
        let remainder = total % slot_count;
        if slot_idx < remainder {
            base.saturating_add(1)
        } else {
            base
        }
    }

    /// Derives GPU device specs from node inventory so GPUs can be reserved independently of slots.
    pub fn derive_gpu_specs(node: &crate::node::Node) -> Vec<GpuDeviceSpec> {
        let info = &node.system_info.info;
        let Some(gpu_info) = info.gpu_info.as_ref() else {
            return Vec::new();
        };

        let overrides = read_gpu_device_overrides();
        let mut specs: Vec<GpuDeviceSpec> = Vec::new();
        let mut seen_device_ids = HashSet::new();
        for device in &gpu_info.devices {
            let uuid = device
                .uuid
                .as_ref()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            let mut override_device_id: Option<String> = None;
            if let Some(entry) = gpu_device_override_for(
                uuid.as_deref(),
                device.pci_bus_id.as_deref(),
                device.index,
                &overrides,
            ) {
                match &entry.action {
                    GpuDeviceOverrideAction::Disable => {
                        continue;
                    }
                    GpuDeviceOverrideAction::OverrideId(id) => {
                        if id.trim().is_empty() {
                            warn!(
                                target: "scheduler",
                                "gpu override for device index {} uses an empty id; ignoring device",
                                device.index
                            );
                            continue;
                        }
                        override_device_id = Some(id.clone());
                    }
                }
            }

            let device_id = match override_device_id.or_else(|| uuid.clone()) {
                Some(id) => id,
                None => {
                    // Skip devices without a UUID unless an override supplied an ID.
                    continue;
                }
            };

            if device_id.starts_with(VFIO_PREFIX) {
                warn!(target: "scheduler", "ignoring Docker GPU ID '{device_id}' with reserved VFIO prefix");
                continue;
            }

            if !seen_device_ids.insert(device_id.clone()) {
                warn!(
                    target: "scheduler",
                    "duplicate gpu device id '{device_id}' detected; skipping device index {}",
                    device.index
                );
                continue;
            }
            specs.push(GpuDeviceSpec {
                device_id,
                index: device.index,
                uuid,
                pci_bus_id: device.pci_bus_id.clone(),
                capabilities: crate::gpu::GpuCapabilities {
                    model: device.name.clone(),
                    memory_bytes: device.memory_total_bytes,
                    compute_capability: device
                        .compute_capability
                        .as_deref()
                        .and_then(|version| version.parse().ok())
                        .unwrap_or_default(),
                },
            });
        }

        specs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        specs
    }

    /// Build or resize the node's slots from the resources left for workloads.
    /// Keep the IDs and capacity of any slots already leased or reserved.
    pub async fn initialize_with_node(
        &self,
        node: &crate::node::Node,
        runtime_config: crate::config::RuntimeSchedulerConfig,
    ) -> Result<SchedulerSnapshot, SchedulerError> {
        let mut gpu_specs = Self::derive_gpu_specs(node);

        // A VFIO device has no host vendor driver and cannot appear in NVML.
        if let Some(runtimes) = self.runtime_set.read().as_ref() {
            for (index, (address, capabilities)) in runtimes.vfio_gpus().enumerate() {
                gpu_specs.push(GpuDeviceSpec {
                    device_id: format!("{VFIO_PREFIX}{address}"),
                    index: index as u32,
                    uuid: None,
                    pci_bus_id: Some(address.clone()),
                    capabilities,
                });
            }
        }

        if let Some(snapshot) = self.snapshot().await? {
            let capacity = Self::workload_capacity(node, runtime_config);

            return self
                .reconcile_recovered_resources(snapshot.version, gpu_specs, capacity)
                .await;
        }

        match self
            .init_resources(Self::derive_slot_specs(node, runtime_config), gpu_specs)
            .await
        {
            Ok(snapshot) => Ok(snapshot),
            Err(SchedulerError::AlreadyInitialized { snapshot }) => {
                self.publish_digest_from_snapshot(&snapshot).await;
                Ok(snapshot)
            }
            Err(err) => Err(err),
        }
    }

    /// Update the restored snapshot before it is advertised to other nodes.
    /// An unchanged budget can reuse the same snapshot version after restart.
    pub(super) async fn reconcile_recovered_resources(
        &self,
        expected_version: u64,
        gpu_devices: Vec<GpuDeviceSpec>,
        capacity: SlotCapacity,
    ) -> Result<SchedulerSnapshot, SchedulerError> {
        let state_guard = self.lock_recovered_state().await?;

        let detected = super::gpus::inventory(gpu_devices);
        loop {
            let current_opt = self.state.load_full();
            let current_arc = match current_opt.as_ref() {
                Some(state) => state.clone(),
                None => return Err(SchedulerError::Uninitialized),
            };
            let current = current_arc.as_ref();

            if current.snapshot.version != expected_version {
                return Err(SchedulerError::SnapshotMismatch {
                    expected_version,
                    current_version: current.snapshot.version,
                    snapshot: current.snapshot.clone(),
                });
            }

            let mut new_snapshot = current.snapshot.clone();

            fit_free_slots(&mut new_snapshot.slots, capacity)?;
            self.restore_gpu_devices(&mut new_snapshot.gpu_devices, &detected)?;

            if new_snapshot == current.snapshot {
                drop(state_guard);
                self.publish_digest_from_snapshot(&new_snapshot).await;
                return Ok(new_snapshot);
            }

            new_snapshot.version = Self::next_snapshot_version(&new_snapshot)?;

            let new_state_arc = Arc::new(SchedulerState::new(new_snapshot.clone()));
            let prev = self
                .state
                .compare_and_swap(&current_opt, Some(new_state_arc.clone()));
            if !ptr_eq_option(&prev, &current_opt) {
                continue;
            }

            if let Err(e) = self.persist_snapshot(new_snapshot.clone()).await {
                let _ = self
                    .state
                    .compare_and_swap(&Some(new_state_arc.clone()), current_opt.clone());
                return Err(SchedulerError::Store(e));
            }

            drop(state_guard);
            self.publish_digest_from_snapshot(&new_snapshot).await;
            return Ok(new_snapshot);
        }
    }
}

/// Count the CPU and memory that existing leases and reservations still require.
fn occupied_capacity(slots: &[ResourceSlot]) -> SlotCapacity {
    let mut occupied = SlotCapacity::new(0, 0);
    for slot in slots.iter().filter(|slot| slot.state != SlotState::Free) {
        occupied.cpu_millis = occupied.cpu_millis.saturating_add(slot.capacity.cpu_millis);
        occupied.memory_bytes = occupied
            .memory_bytes
            .saturating_add(slot.capacity.memory_bytes);
    }

    occupied
}

/// Redistribute the remaining CPU and memory across free slots when the
/// daemon starts with a different set of runtimes or a new eBPF map size.
fn fit_free_slots(
    slots: &mut [ResourceSlot],
    capacity: SlotCapacity,
) -> Result<(), SchedulerError> {
    let occupied = occupied_capacity(slots);
    let cpu = capacity.cpu_millis.saturating_sub(occupied.cpu_millis);
    let memory = capacity
        .memory_bytes
        .checked_sub(occupied.memory_bytes)
        .ok_or(SchedulerError::MemoryReserveUnavailable {
            occupied: occupied.memory_bytes,
            limit: capacity.memory_bytes,
        })?;

    let free = slots
        .iter()
        .filter(|slot| slot.state == SlotState::Free)
        .count() as u64;
    let available = slots
        .iter_mut()
        .filter(|slot| slot.state == SlotState::Free);
    for (index, slot) in available.enumerate() {
        slot.capacity.cpu_millis = Scheduler::split_even_capacity(cpu, index as u64, free);
        slot.capacity.memory_bytes = Scheduler::split_even_capacity(memory, index as u64, free);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// Adding or removing a worker reserve only changes the free slots.
    #[test]
    fn worker_reserve_preserves_occupied_slots() -> Result<(), SchedulerError> {
        let leased = ResourceSlot {
            slot_id: 1,
            capacity: SlotCapacity::new(100, 100),
            state: SlotState::Leased(crate::scheduler::LeaseReservation {
                lease_id: Uuid::new_v4(),
                coordinator_node_id: Uuid::new_v4(),
                task_id: Uuid::new_v4(),
                expires_at_unix_ms: 100,
                group_id: None,
            }),
        };
        let mut slots = vec![
            leased.clone(),
            ResourceSlot {
                slot_id: 2,
                capacity: SlotCapacity::new(100, 100),
                state: SlotState::Free,
            },
            ResourceSlot {
                slot_id: 3,
                capacity: SlotCapacity::new(100, 100),
                state: SlotState::Free,
            },
        ];

        let original = slots.clone();
        let reduced = SlotCapacity::new(229, 251);
        fit_free_slots(&mut slots, reduced)?;
        let after_first_start = slots.clone();
        fit_free_slots(&mut slots, reduced)?;

        assert_eq!(slots[0], leased, "a live lease keeps its slot capacity");
        assert_eq!(
            slots[1].capacity.cpu_millis + slots[2].capacity.cpu_millis,
            129
        );
        assert_eq!(
            slots[1].capacity.memory_bytes + slots[2].capacity.memory_bytes,
            151
        );
        assert_eq!(
            slots, after_first_start,
            "reapplying the same budget must not shrink slots again"
        );

        fit_free_slots(&mut slots, SlotCapacity::new(300, 300))?;
        assert_eq!(
            slots, original,
            "removing the worker returns its full budget"
        );

        Ok(())
    }
}
