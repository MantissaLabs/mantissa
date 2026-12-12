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
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SessionDisk {
    pub session_id: Uuid,
    pub restore_run_id: Option<Uuid>,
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
    pub session: Option<SessionDisk>,
    pub state: LeaseState,
}
