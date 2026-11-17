//! Image inspection and filesystem construction run by Mantissa inside restricted child processes.

mod entrypoint;
mod filesystem;
mod inspect;
mod process;

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

pub use entrypoint::run_worker_if_requested;
pub use filesystem::copy;
pub use filesystem::prepare;
pub use inspect::inspect;
pub use process::{ImageConfiguration, ImageProcess};

pub const PREPARATION_FORMAT: u32 = 1;
pub const FILESYSTEM_BLOCK_BYTES: u64 = 4096;
pub(super) const WORKER_ARGUMENT: &str = "--mantissa-image-worker";

/// Verified source layers and bounded filesystem settings supplied by the host.
#[derive(Clone, Serialize, Deserialize)]
pub struct Request {
    pub layers: Vec<Layer>,
    pub max_expanded_bytes: u64,
    pub max_inodes: u64,
    pub disk_bytes: u64,
    pub disk_inodes: u64,
    pub filesystem_uuid: String,
    pub umoci: PathBuf,
    pub mke2fs: PathBuf,
}

/// Layer identity includes the uncompressed digest covered by the source image configuration.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Layer {
    pub digest: String,
    pub diff_id: String,
    pub gzip: bool,
}

/// Conservative allocation estimate produced before creating an extracted filesystem.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Inspection {
    pub archive_bytes: u64,
    pub file_bytes: u64,
    pub inodes: u64,
}

/// Metadata returned only after both layer application and ext4 construction succeed.
#[derive(Clone, Serialize, Deserialize)]
pub struct Prepared {
    pub process: ImageProcess,
    pub disk_bytes: u64,
    pub filesystem_uuid: String,
}

/// Reports storage exhaustion even when a full filesystem prevents writing a result file.
pub const CAPACITY_EXIT_CODE: u8 = 75;

/// Distinguishes rejected layer metadata from a worker process or tool failure.
pub const CONTENT_EXIT_CODE: u8 = 65;
