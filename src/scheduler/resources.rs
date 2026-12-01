use std::collections::HashSet;
use std::sync::Arc;

use tracing::warn;

use crate::gpu::{GpuDeviceOverrideAction, gpu_device_override_for, read_gpu_device_overrides};

use super::state::{SchedulerState, ptr_eq_option};
use super::{
    GpuDevice, GpuDeviceSpec, GpuDeviceState, ResourceSlot, Scheduler, SchedulerError,
    SchedulerSnapshot, SlotCapacity, SlotSpec, SlotState,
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

        let gpu_devices = Self::materialize_gpu_devices(gpu_devices);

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

    /// Normalizes GPU specs into snapshot entries with stable ordering.
    fn materialize_gpu_devices<I>(gpu_devices: I) -> Vec<GpuDevice>
    where
        I: IntoIterator<Item = GpuDeviceSpec>,
    {
        let mut gpu_specs: Vec<GpuDeviceSpec> = gpu_devices.into_iter().collect();
        gpu_specs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        gpu_specs.dedup_by(|a, b| a.device_id == b.device_id);

        gpu_specs
            .into_iter()
            .map(|spec| GpuDevice {
                device_id: spec.device_id,
                index: spec.index,
                uuid: spec.uuid,
                pci_bus_id: spec.pci_bus_id,
                name: spec.name,
                memory_total_bytes: spec.memory_total_bytes,
                state: GpuDeviceState::Free,
            })
            .collect()
    }

    /// Derives the initial slot specifications from allocatable node resources after reserve.
    ///
    /// Bootstrap subtracts a small per-node CPU and memory reserve before materializing slots so
    /// control-plane and system work retain headroom even when user workloads fill the scheduler.
    pub fn derive_slot_specs(
        node: &crate::node::Node,
        runtime_config: crate::config::RuntimeSchedulerConfig,
    ) -> Vec<SlotSpec> {
        let info = &node.system_info.info;

        let logical_cpus = info
            .cpu_info
            .as_ref()
            .map(|cpu| cpu.num_logical_cpus.max(1) as u64)
            .unwrap_or(1);

        let total_memory = info.mem_info.as_ref().map(|mem| mem.total).unwrap_or(0);
        let total_cpu_millis = logical_cpus.saturating_mul(1_000);
        let allocatable_cpu_millis =
            total_cpu_millis.saturating_sub(runtime_config.reserved_cpu_millis);
        let allocatable_memory = total_memory.saturating_sub(runtime_config.reserved_memory_bytes);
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
                    0,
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

            if !seen_device_ids.insert(device_id.clone()) {
                warn!(
                    target: "scheduler",
                    "duplicate gpu device id '{device_id}' detected; skipping device index {}",
                    device.index
                );
                continue;
            }
            specs.push(GpuDeviceSpec::new(
                device_id,
                device.index,
                uuid,
                device.pci_bus_id.clone(),
                device.name.clone(),
                device.memory_total_bytes,
            ));
        }

        specs.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        specs
    }

    /// Reserve memory for eBPF before publishing allocatable resources.
    /// On restart, fit the free slots into the new budget without changing
    /// the IDs or capacity of slots already committed to workloads.
    pub async fn initialize_with_node(
        &self,
        node: &crate::node::Node,
        mut runtime_config: crate::config::RuntimeSchedulerConfig,
        map_memory_bytes: u64,
    ) -> Result<SchedulerSnapshot, SchedulerError> {
        runtime_config.reserved_memory_bytes = runtime_config
            .reserved_memory_bytes
            .saturating_add(map_memory_bytes);

        if let Some(snapshot) = self.snapshot().await? {
            let memory_limit = node
                .system_info
                .info
                .mem_info
                .as_ref()
                .filter(|_| map_memory_bytes > 0)
                .map(|memory| {
                    memory
                        .total
                        .saturating_sub(runtime_config.reserved_memory_bytes)
                });
            let gpu_specs = if snapshot.gpu_devices.is_empty() {
                Self::derive_gpu_specs(node)
            } else {
                Vec::new()
            };

            return self
                .reconcile_recovered_resources(snapshot.version, gpu_specs, memory_limit)
                .await;
        }

        match self
            .init_resources(
                Self::derive_slot_specs(node, runtime_config),
                Self::derive_gpu_specs(node),
            )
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
    async fn reconcile_recovered_resources(
        &self,
        expected_version: u64,
        gpu_devices: Vec<GpuDeviceSpec>,
        memory_limit: Option<u64>,
    ) -> Result<SchedulerSnapshot, SchedulerError> {
        let state_guard = self.lock_recovered_state().await?;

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
            if new_snapshot.gpu_devices.is_empty() {
                new_snapshot.gpu_devices = Self::materialize_gpu_devices(gpu_devices.clone());
            }
            if let Some(limit) = memory_limit {
                fit_free_slot_memory(&mut new_snapshot.slots, limit)?;
            }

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

/// Rebalance only free memory. A running task can still rely on the capacity
/// promised by its slots, even after the node adopts a larger system reserve.
fn fit_free_slot_memory(slots: &mut [ResourceSlot], limit: u64) -> Result<(), SchedulerError> {
    let (free, occupied) = slots.iter().fold((0u64, 0u64), |(free, occupied), slot| {
        let bytes = slot.capacity.memory_bytes;
        if slot.state == SlotState::Free {
            (free.saturating_add(bytes), occupied)
        } else {
            (free, occupied.saturating_add(bytes))
        }
    });
    let allowed_free = limit
        .checked_sub(occupied)
        .ok_or(SchedulerError::MemoryReserveUnavailable { occupied, limit })?;
    if free <= allowed_free {
        return Ok(());
    }

    // Scale a running total so rounding does not lose any bytes from the new
    // budget. The last free slot gets the remaining bytes.
    let mut original = 0u64;
    let mut resized = 0u64;
    for slot in slots
        .iter_mut()
        .filter(|slot| slot.state == SlotState::Free)
    {
        original = original.saturating_add(slot.capacity.memory_bytes);
        let next = (u128::from(original) * u128::from(allowed_free) / u128::from(free)) as u64;
        slot.capacity.memory_bytes = next - resized;
        resized = next;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    /// A restart shrinks the free capacity once and preserves a live lease.
    #[test]
    fn map_memory_reserve_preserves_occupied_slots() -> Result<(), SchedulerError> {
        let leased = ResourceSlot {
            slot_id: 1,
            capacity: SlotCapacity::new(100, 100, 0),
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
                capacity: SlotCapacity::new(100, 100, 0),
                state: SlotState::Free,
            },
            ResourceSlot {
                slot_id: 3,
                capacity: SlotCapacity::new(100, 100, 0),
                state: SlotState::Free,
            },
        ];

        fit_free_slot_memory(&mut slots, 251)?;
        let after_first_start = slots.clone();
        fit_free_slot_memory(&mut slots, 251)?;

        assert_eq!(slots[0], leased, "a live lease keeps its slot capacity");
        assert_eq!(
            slots[1].capacity.memory_bytes + slots[2].capacity.memory_bytes,
            151
        );
        assert_eq!(
            slots, after_first_start,
            "reapplying the same budget must not shrink slots again"
        );
        Ok(())
    }
}
