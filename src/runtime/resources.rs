use std::sync::Arc;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::types::{RuntimeError, RuntimeResult};

const MIB: u64 = 1024 * 1024;

/// Measured allowances published with a backend's complete execution contract.
/// Assignments retain this generation so admission and launch charge the same budget.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct RuntimeOverhead {
    pub generation: u64,
    pub guest_memory_bytes: u64,
    pub host_memory_bytes: u64,
    pub cpu_millis: u64,
    pub max_vcpus: u32,
}

/// Application limits and the larger host reservation for one admitted workload.
#[derive(
    Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize,
)]
pub struct RuntimeReservation {
    pub application_cpu_millis: u64,
    pub application_memory_bytes: u64,
    pub reserved_cpu_millis: u64,
    pub reserved_memory_bytes: u64,
    pub guest_memory_bytes: u64,
    pub vcpus: u32,
    pub overhead: RuntimeOverhead,
}

impl RuntimeOverhead {
    /// Uses one allowance encoding for peer advertisements and local instance ownership.
    pub(crate) fn write_capnp(
        &self,
        mut builder: mantissa_protocol::topology::runtime_overhead::Builder<'_>,
    ) {
        builder.set_generation(self.generation);
        builder.set_guest_memory_bytes(self.guest_memory_bytes);
        builder.set_host_memory_bytes(self.host_memory_bytes);
        builder.set_cpu_millis(self.cpu_millis);
        builder.set_max_vcpus(self.max_vcpus);
    }

    /// Restores the allowance generation used to verify an assignment's charged resources.
    pub(crate) fn read_capnp(
        reader: mantissa_protocol::topology::runtime_overhead::Reader<'_>,
    ) -> Self {
        Self {
            generation: reader.get_generation(),
            guest_memory_bytes: reader.get_guest_memory_bytes(),
            host_memory_bytes: reader.get_host_memory_bytes(),
            cpu_millis: reader.get_cpu_millis(),
            max_vcpus: reader.get_max_vcpus(),
        }
    }

    /// Charges application limits and runtime allowances with checked integer arithmetic.
    /// Guest RAM rounds up to MiB before the host process allowance is added.
    pub fn reserve(
        self,
        cpu_millis: u64,
        memory_bytes: u64,
        microvm: bool,
    ) -> RuntimeResult<RuntimeReservation> {
        self.reserve_workload(cpu_millis, memory_bytes, microvm, false)
    }

    /// Computes the full reservation used for scheduling, launch and recovery.
    /// GPU microVMs need room for the initramfs and its unpacked files at once.
    pub fn reserve_workload(
        self,
        cpu_millis: u64,
        memory_bytes: u64,
        microvm: bool,
        gpu: bool,
    ) -> RuntimeResult<RuntimeReservation> {
        if self.generation == 0 && self != Self::default() {
            return Err(RuntimeError::OperationFailed(
                "runtime allowance requires a measured generation".into(),
            ));
        }

        let overflow =
            || RuntimeError::OperationFailed("runtime resource reservation overflow".into());
        let mut reservation = RuntimeReservation {
            application_cpu_millis: cpu_millis,
            application_memory_bytes: memory_bytes,
            reserved_cpu_millis: cpu_millis
                .checked_add(self.cpu_millis)
                .ok_or_else(overflow)?,
            overhead: self,
            ..Default::default()
        };

        let memory = if microvm {
            let vcpus = cpu_millis.div_ceil(1000);
            if vcpus == 0 || vcpus > u64::from(self.max_vcpus) || self.generation == 0 {
                return Err(RuntimeError::OperationFailed(
                    "microVM CPU request exceeds the measured runtime profile".into(),
                ));
            }

            reservation.vcpus = u32::try_from(vcpus).map_err(|_| overflow())?;
            let driver_bytes = if gpu { 1024 * MIB } else { 0 };
            let guest = memory_bytes
                .checked_add(self.guest_memory_bytes)
                .and_then(|bytes| bytes.checked_add(driver_bytes))
                .ok_or_else(overflow)?;
            reservation.guest_memory_bytes =
                guest.div_ceil(MIB).checked_mul(MIB).ok_or_else(overflow)?;
            reservation.guest_memory_bytes
        } else {
            memory_bytes
        };
        reservation.reserved_memory_bytes = memory
            .checked_add(self.host_memory_bytes)
            .ok_or_else(overflow)?;

        Ok(reservation)
    }
}

/// Node-local byte budget shared by downloads, preparation, and writable disks.
#[derive(Clone)]
pub struct RuntimeStorageBudget {
    state: Arc<Mutex<StorageState>>,
}

struct StorageState {
    limit: u64,
    reserved: u64,
}

/// Owns one conservative byte reservation until preparation or instance cleanup finishes.
/// The owner retains this guard while physical files exist and transfers it on adoption.
pub struct RuntimeStorageReservation {
    state: Arc<Mutex<StorageState>>,
    bytes: u64,
}

impl RuntimeStorageBudget {
    /// Establishes the node's shared runtime storage ceiling before workers are started.
    pub fn new(limit: u64) -> Self {
        Self {
            state: Arc::new(Mutex::new(StorageState { limit, reserved: 0 })),
        }
    }

    /// Reports bytes still owned by cache files, preparation workers, and private runtime disks.
    pub fn reserved_bytes(&self) -> u64 {
        self.state.lock().reserved
    }

    /// Accounts for existing files before eviction, including files above a reduced node limit.
    pub(crate) fn restore(&self, bytes: u64) -> RuntimeResult<RuntimeStorageReservation> {
        let mut state = self.state.lock();
        state.reserved = state.reserved.checked_add(bytes).ok_or_else(|| {
            RuntimeError::OperationFailed("restored runtime storage accounting overflow".into())
        })?;

        Ok(RuntimeStorageReservation {
            state: self.state.clone(),
            bytes,
        })
    }

    /// Reserves worst-case physical bytes before a worker or writer is acquired.
    /// Reflinks and sparse files receive the same charge as fully allocated files.
    pub fn reserve(&self, bytes: u64) -> RuntimeResult<RuntimeStorageReservation> {
        let mut state = self.state.lock();
        let reserved = state
            .reserved
            .checked_add(bytes)
            .filter(|reserved| *reserved <= state.limit)
            .ok_or_else(|| {
                RuntimeError::OperationFailed("runtime storage budget exhausted".into())
            })?;
        state.reserved = reserved;

        Ok(RuntimeStorageReservation {
            state: self.state.clone(),
            bytes,
        })
    }
}

impl Drop for RuntimeStorageReservation {
    /// Returns the reservation exactly once when its sole owner completes cleanup.
    fn drop(&mut self) {
        self.state.lock().reserved -= self.bytes;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Application limits stay unchanged while guest and host budgets include allowances.
    #[test]
    fn microvm_rounding_and_overflow_are_checked() {
        let overhead = RuntimeOverhead {
            generation: 1,
            guest_memory_bytes: 32 * MIB,
            host_memory_bytes: 8 * MIB,
            cpu_millis: 50,
            max_vcpus: 32,
        };
        let reserved = overhead
            .reserve(1001, MIB + 1, true)
            .expect("reserve guest");

        assert_eq!(reserved.vcpus, 2);
        assert_eq!(reserved.application_memory_bytes, MIB + 1);
        assert_eq!(reserved.guest_memory_bytes, 34 * MIB);
        assert_eq!(reserved.reserved_memory_bytes, 42 * MIB);
        assert_eq!(reserved.reserved_cpu_millis, 1051);

        let gpu = overhead
            .reserve_workload(1001, MIB + 1, true, true)
            .expect("reserve the NVIDIA guest");
        assert_eq!(
            gpu.application_memory_bytes,
            reserved.application_memory_bytes
        );
        assert_eq!(
            gpu.guest_memory_bytes,
            reserved.guest_memory_bytes + 1024 * MIB
        );
        assert_eq!(
            gpu.reserved_memory_bytes,
            reserved.reserved_memory_bytes + 1024 * MIB
        );

        let docker = RuntimeOverhead::default()
            .reserve_workload(1000, MIB, false, true)
            .expect("reserve Docker GPU");
        assert_eq!(docker.reserved_memory_bytes, MIB);

        assert!(overhead.reserve(32_001, MIB, true).is_err());
        assert!(overhead.reserve(u64::MAX, MIB, true).is_err());
        assert!(overhead.reserve(1000, u64::MAX, true).is_err());
        assert!(RuntimeOverhead::default().reserve(1000, MIB, true).is_err());
    }

    /// Failed gang preparation releases earlier reservations when its guards are dropped.
    #[test]
    fn storage_admission_releases_owned_bytes_after_failure() {
        let budget = RuntimeStorageBudget::new(100);
        let first = budget.reserve(60).expect("reserve first disk");

        assert!(budget.reserve(41).is_err());
        assert!(budget.reserve(u64::MAX).is_err());
        drop(first);

        assert!(budget.reserve(100).is_ok());
    }
}
