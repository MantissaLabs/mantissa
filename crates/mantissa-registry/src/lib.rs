//! Durable, repository-scoped OCI content on a single storage node.

mod grants;
mod manifest;
mod oci;
mod store;
mod tls;
mod upload;

pub use grants::{Grant, GrantReader, GrantRecord, GrantSpec};
pub use manifest::{
    Descriptor, Digest, MAX_MANIFEST_BYTES, ManifestMetadata, ManifestReference, Referrer,
    validate_repository,
};
pub use oci::auth::RegistryAuth;
pub use oci::cluster::{ClusterHandler, Operation, local_router, registry_error};
pub use oci::discovery::{filter_referrer_list, filter_tag_list};
pub use oci::download::{cached_layer_response, check_manifest_write};
pub use oci::{Action, serve_loopback};
pub use store::{Blob, CachedLayer, ContentStore, Limits, ReferrerPage, StoredManifest};
pub use tls::{BoundRegistry, ListenerConfig};
pub use upload::UPLOAD_LIFETIME_SECS;
pub use uuid::Uuid as UploadId;

pub const IMAGE_ADMISSION_HEADER: &str = "mantissa-image-admission";
pub const IMAGE_RETIRING_HEADER: &str = "mantissa-image-retiring";

use std::io;

use thiserror::Error;

pub type Result<T> = std::result::Result<T, Error>;

/// Distinguishes retryable transfer limits, invalid writes, and unavailable local storage.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid registry repository name")]
    Repository,
    #[error("unknown registry repository")]
    RepositoryUnknown,
    #[error("repository access denied")]
    Denied,
    #[error("invalid manifest tag")]
    Tag,
    #[error("unknown registry manifest")]
    ManifestUnknown,
    #[error("unknown registry blob")]
    BlobUnknown,
    #[error("image digest is being retired")]
    Retiring,
    #[error("registry tag is already bound to a different manifest")]
    ImmutableTag,
    #[error("the required registry holders are unavailable")]
    Unavailable,
    #[error("registry member {0} is still syncing with the cluster")]
    MemberSyncing(uuid::Uuid),
    #[error("expected a lowercase SHA-256 digest")]
    Digest,
    #[error("uploaded bytes do not match the expected digest")]
    DigestMismatch,
    #[error("uploaded bytes do not match the expected size")]
    SizeMismatch,
    #[error("expected upload offset {expected}")]
    Offset { expected: u64 },
    #[error("upload session is unknown in this repository")]
    UploadUnknown,
    #[error("another request is using this upload")]
    UploadBusy,
    #[error("upload is committing its verified content")]
    Finalizing,
    #[error("registry transfer limit reached")]
    TransferLimit,
    #[error("registry repository quota exceeded")]
    RepositoryQuota,
    #[error("manifest references a missing blob or manifest")]
    ManifestBlobUnknown,
    #[error("another manifest still refers to this digest")]
    ManifestReferenced,
    #[error("include the signature's retiring subject in the same deletion batch")]
    SignatureSubjectRequired,
    #[error("registry filesystem is below its free space limit")]
    DiskHeadroom,
    #[error("invalid registry store limits")]
    Limits,
    #[error(
        "registry grants require a future expiry and between 1 and 32 repositories with at least one action"
    )]
    Grant,
    #[error("invalid manifest: {0}")]
    Manifest(&'static str),
    #[error("inconsistent registry state: {0}")]
    State(&'static str),
    #[error("registry disk operation failed: {0}")]
    Io(#[from] io::Error),
    #[error("registry database could not open: {0}")]
    Database(#[from] redb::DatabaseError),
    #[error("registry transaction failed: {0}")]
    Transaction(#[from] redb::TransactionError),
    #[error("registry table operation failed: {0}")]
    Table(#[from] redb::TableError),
    #[error("registry database storage failed: {0}")]
    Storage(#[from] redb::StorageError),
    #[error("registry commit failed: {0}")]
    Commit(#[from] redb::CommitError),
    #[error("registry metadata encoding failed: {0}")]
    Metadata(#[from] serde_json::Error),
}
