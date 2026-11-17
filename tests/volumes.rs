#[macro_use]
mod common;

#[path = "volumes/creation.rs"]
mod creation;
#[path = "volumes/deletion.rs"]
mod deletion;
#[path = "volumes/local.rs"]
mod local;
#[path = "volumes/postgres.rs"]
mod postgres;
#[path = "volumes/recovery.rs"]
mod recovery;
#[path = "volumes/restart.rs"]
mod restart;
#[path = "volumes/split.rs"]
mod split;
#[path = "volumes/support.rs"]
mod support;
#[path = "volumes/sync.rs"]
mod sync;

#[cfg(all(target_os = "linux", feature = "firecracker-tests"))]
#[path = "volumes/firecracker.rs"]
mod firecracker;
