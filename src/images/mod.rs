//! Resolves accepted image revisions and prepares node-local application disks.
//! Registry credentials stay here and never enter workload records or preparation workers.

mod boot;
mod cache;
pub mod config;
pub(crate) mod credentials;
mod error;
mod isolation;
pub(crate) mod leases;
mod preparation;
pub(crate) mod reference;
mod registry;
mod service;
mod signatures;
mod transport;
mod worker;

#[cfg(target_os = "linux")]
pub(crate) use boot::BootCachePin;
pub use boot::PreparedBoot;
pub(crate) use cache::PreparationPhase;
pub(crate) use cache::{SnapshotSource, StagedSnapshot};
pub use error::{ImageError, ImageResult};
pub use leases::{ImageOwner, SessionDisk};
pub use preparation::{ImageProcess, run_worker_if_requested};
pub(crate) use registry::RegistrySession;
pub use service::ImageService;
pub(crate) use service::ImageTarget;
pub(crate) use signatures::BUNDLE_MEDIA_TYPE as SIGNATURE_BUNDLE_MEDIA_TYPE;

#[cfg(test)]
mod tests;

#[cfg(test)]
#[path = "../../tests/common/images.rs"]
pub(crate) mod fixtures;

#[cfg(all(test, target_os = "linux", feature = "firecracker-tests"))]
#[path = "../../tests/common/guest.rs"]
mod guest_fixture;

/// Bounds local trust files before parsing certificates or signature verification keys.
async fn read_file(path: &std::path::Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other(
            "image configuration file exceeds its byte limit",
        ));
    }

    Ok(bytes)
}
