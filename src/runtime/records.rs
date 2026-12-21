use std::fmt;
use std::path::PathBuf;

use uuid::Uuid;
use zeroize::Zeroizing;

use super::resources::RuntimeReservation;
use super::types::RuntimeInstanceRef;

/// Local storage granted by the volume layer, never replicated with workload intent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeAttachmentSource {
    HostPath(PathBuf),
    BlockDevice(PathBuf),
}

/// One owned attachment with a workload-local target and explicit access mode.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeAttachment {
    pub id: Uuid,
    pub source: RuntimeAttachmentSource,
    pub target: PathBuf,
    pub read_only: bool,
}

/// Requests a replicated filesystem for a VM. The backend obtains the exclusive
/// claim after it has saved its launch identity.
#[derive(Clone)]
pub struct RuntimeBlockVolume {
    pub key: mantissa_volume::catalog::ReplicaKey,
    pub filesystem: crate::volumes::types::ReplicatedVolumeFilesystem,
    pub ownership: crate::volumes::types::FilesystemOwnership,
    pub target: PathBuf,
    pub read_only: bool,
}

/// Decrypted file content held only while configuring one runtime instance.
pub struct ResolvedSecretFile {
    pub bytes: Zeroizing<Vec<u8>>,
    pub target: PathBuf,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
}

impl fmt::Debug for ResolvedSecretFile {
    /// Keeps secret content out of diagnostics even when launch configuration is logged.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ResolvedSecretFile")
            .field("target", &self.target)
            .field("mode", &self.mode)
            .field("uid", &self.uid)
            .field("gid", &self.gid)
            .finish_non_exhaustive()
    }
}

/// Carries ephemeral file projections and the node scope for host-side cleanup.
#[derive(Clone)]
pub struct RuntimeSecretFiles {
    pub node_id: Uuid,
    pub entries: std::sync::Arc<[ResolvedSecretFile]>,
}

/// Verified application disk owned by the executing node's image cache.
#[derive(Clone)]
pub struct PreparedImage {
    pub manifest_digest: String,
    pub architecture: String,
    pub disk_path: PathBuf,
    pub allocated_bytes: u64,
    pub cache_entry: String,
    pub process: std::sync::Arc<crate::images::ImageProcess>,
    pub lease_id: Option<Uuid>,
    pub(crate) session_disk: Option<std::sync::Arc<crate::images::SessionDisk>>,
    pub filesystem_uuid: String,
    base: Option<std::sync::Arc<PreparedImage>>,
    storage: std::sync::Arc<super::resources::RuntimeStorageReservation>,
}

/// Backend input keeps OCI references distinct from verified bases used to allocate private VM disks.
#[derive(Clone, Debug)]
pub enum RuntimeImage {
    Oci(String),
    Prepared(std::sync::Arc<PreparedImage>),
}

impl Default for RuntimeImage {
    /// Keeps incomplete create requests on the OCI path until their image reference is validated.
    fn default() -> Self {
        Self::Oci(String::new())
    }
}

impl From<String> for RuntimeImage {
    /// Keeps ordinary image references on the OCI path until preparation produces a disk.
    fn from(reference: String) -> Self {
        Self::Oci(reference)
    }
}

impl RuntimeImage {
    /// Reports image identity without exposing cache ownership or converting disks into OCI tags.
    pub fn reference(&self) -> &str {
        match self {
            Self::Oci(reference) => reference,
            Self::Prepared(image) => &image.manifest_digest,
        }
    }
}

/// Identifies a Linux process without confusing a reused PID with a surviving VM.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuntimeProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub host_boot_id: Uuid,
}

/// Workload attempt saved before a backend acquires host resources for that launch.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeLaunchIdentity {
    /// Identifies the worker responsible for cleanup when several nodes share a runtime.
    pub node_id: Uuid,
    pub workload_id: Uuid,
    pub task_epoch: u64,
    pub attempt: u64,
    /// Authorizes replacing the boot of the previous attempt on the same node assignment.
    pub previous_attempt: Option<u64>,
    pub slot_ids: Vec<u64>,
}

/// Local recovery record for a runtime instance and the resources it owns.
/// Plaintext environment variables and secret content cannot enter this record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeInstanceRecord {
    pub workload_id: Uuid,
    pub task_epoch: u64,
    pub launch_id: Uuid,
    pub runtime: RuntimeInstanceRef,
    pub boot_generation: u64,
    pub process: Option<RuntimeProcessIdentity>,
    pub owned_paths: Vec<PathBuf>,
    pub attachments: Vec<RuntimeAttachment>,
    pub slot_ids: Vec<u64>,
    pub gpu_device_ids: Vec<String>,
    pub resources: RuntimeReservation,
    pub reserved_storage_bytes: u64,

    /// Recovery bytes interpreted only by the backend named by runtime.backend_kind.
    pub backend_state: Vec<u8>,
}

impl PreparedImage {
    /// Transfers a cache reservation into shared ownership retained by every prepared-image user.
    pub fn new(
        manifest_digest: String,
        architecture: String,
        disk_path: PathBuf,
        allocated_bytes: u64,
        cache_entry: String,
        storage: super::resources::RuntimeStorageReservation,
    ) -> Self {
        Self {
            manifest_digest,
            architecture,
            disk_path,
            allocated_bytes,
            cache_entry,
            process: Default::default(),
            lease_id: None,
            session_disk: None,
            filesystem_uuid: String::new(),
            base: None,
            storage: std::sync::Arc::new(storage),
        }
    }

    /// Retains the verified base while assigning a distinct writable inode to one launch.
    pub(crate) fn private_copy(
        &self,
        lease_id: Uuid,
        session_disk: Option<std::sync::Arc<crate::images::SessionDisk>>,
        path: PathBuf,
        storage: super::resources::RuntimeStorageReservation,
    ) -> Self {
        Self {
            manifest_digest: self.manifest_digest.clone(),
            architecture: self.architecture.clone(),
            disk_path: path,
            allocated_bytes: self.allocated_bytes,
            cache_entry: self.cache_entry.clone(),
            process: self.process.clone(),
            lease_id: Some(lease_id),
            session_disk,
            base: Some(std::sync::Arc::new(self.clone())),
            storage: std::sync::Arc::new(storage),
            filesystem_uuid: self.filesystem_uuid.clone(),
        }
    }

    /// Prevents a VM from receiving the read-only cached base as its writable application disk.
    pub fn is_private(&self) -> bool {
        self.lease_id.is_some() && self.base.is_some()
    }

    /// Reports whether a cache entry is still retained by another launch or running instance.
    pub fn is_shared(&self) -> bool {
        std::sync::Arc::strong_count(&self.storage) > 1
    }
}

impl fmt::Debug for PreparedImage {
    /// Reports verified metadata while keeping reservation ownership internal to the cache.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PreparedImage")
            .field("manifest_digest", &self.manifest_digest)
            .field("architecture", &self.architecture)
            .field("disk_path", &self.disk_path)
            .field("allocated_bytes", &self.allocated_bytes)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::resources::RuntimeStorageBudget;

    /// Cache users retain their byte reservation until the last image reference is released.
    #[test]
    fn prepared_image_retains_its_cache_reservation() {
        let budget = RuntimeStorageBudget::new(100);
        let image = PreparedImage::new(
            "sha256:example".into(),
            "aarch64".into(),
            "/cache/disk".into(),
            100,
            "cache-entry".into(),
            budget.reserve(100).expect("reserve image bytes"),
        );
        let reader = image.clone();

        assert!(image.is_shared());
        drop(image);
        assert!(budget.reserve(1).is_err());

        drop(reader);

        assert!(budget.reserve(100).is_ok());
    }

    /// Diagnostics can report launch metadata without printing plaintext secret values.
    #[test]
    fn launch_debug_output_redacts_decrypted_values() {
        let secret = ResolvedSecretFile {
            bytes: Zeroizing::new(b"private-secret-content".to_vec()),
            target: "/run/secrets/key".into(),
            mode: 0o400,
            uid: 1000,
            gid: 1000,
        };
        let request = crate::runtime::types::RuntimeCreateRequest {
            env_vars: Some(Zeroizing::new(vec![
                "PASSWORD=private-secret-content".into(),
            ])),
            ..Default::default()
        };

        assert!(!format!("{secret:?}").contains("private-secret-content"));
        assert!(!format!("{request:?}").contains("private-secret-content"));
    }
}
