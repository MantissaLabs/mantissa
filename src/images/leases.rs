use std::sync::Arc;

use mantissa_protocol::images_capnp::volume_generation;
use mantissa_volume::catalog::ReplicaKey;
use uuid::Uuid;

/// Workload revision and attempt which must never share a writable image with another launch.
#[derive(
    Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, serde::Serialize, serde::Deserialize,
)]
pub struct ImageOwner {
    pub workload_id: Uuid,
    pub task_epoch: u64,
    pub launch_attempt: u64,
}

/// The workload ID identifies the new run. Its first disk comes from the
/// base image unless the session names a previous run to restore.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionDisk {
    pub session_id: Uuid,
    pub restore_run_id: Option<Uuid>,
    /// The mount order comes from the immutable session template. Each
    /// generation identifies the storage that was visible to this turn.
    pub volumes: Vec<ReplicaKey>,
}

/// Store the same volume identity in the VM recovery record and the disk
/// lease that survives its removal. Writer authority stays with the driver.
pub(crate) fn write_volume_keys(
    mut entries: capnp::struct_list::Builder<'_, volume_generation::Owned>,
    keys: &[ReplicaKey],
) {
    for (index, key) in keys.iter().enumerate() {
        let mut entry = entries.reborrow().get(index as u32);
        entry.set_volume_id(key.volume_id().as_bytes());
        entry.set_generation(key.generation().get());
    }
}

/// Decode the exact generations required to recover a VM or restore its disk.
pub(crate) fn read_volume_keys(
    entries: capnp::struct_list::Reader<'_, volume_generation::Owned>,
) -> anyhow::Result<Vec<ReplicaKey>> {
    entries
        .iter()
        .map(|entry| {
            let id = Uuid::from_slice(entry.get_volume_id()?)?;
            Ok(ReplicaKey::new(
                mantissa_volume::VolumeId::new(id)?,
                mantissa_volume::VolumeGeneration::new(entry.get_generation())?,
            ))
        })
        .collect()
}

/// Only writable disks belong to live VMs. The session keeps the disk
/// between retention at shutdown and verification after releasing slots.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LeaseState {
    Preparing,
    Writable,
    Retained,
    Verified(String),
}

/// Local ownership is persisted before files are allocated and retained through runtime cleanup.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct LeaseRecord {
    pub id: Uuid,
    pub owner: ImageOwner,
    pub cache_key: String,
    pub disk_bytes: u64,
    pub session: Option<Arc<SessionDisk>>,
    pub state: LeaseState,
}
