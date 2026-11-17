use uuid::Uuid;

/// Workload revision and attempt which must never share a writable image with another launch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct ImageOwner {
    pub workload_id: Uuid,
    pub task_epoch: u64,
    pub launch_attempt: u64,
}

/// Local ownership is persisted before files are allocated and retained through runtime cleanup.
#[derive(Clone)]
pub(crate) struct LeaseRecord {
    pub id: Uuid,
    pub owner: ImageOwner,
    pub cache_key: String,
    pub disk_bytes: u64,
    pub ready: bool,
}
