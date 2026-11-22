use std::io;

use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use futures::{TryStreamExt, future::BoxFuture};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, LOCATION};
use http::{HeaderValue, Method, StatusCode};
use mantissa_registry::{Digest, Error, ManifestReference, Operation, validate_repository};
use tokio_util::io::{ReaderStream, StreamReader};
use uuid::Uuid;

use super::transport::{PeerOperation, ReadAccess, ReplicaPlacement};
use super::{RegistryCluster, RetiredImage, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{
    PublicationState, RegistryRepository, RepositoryPlacement,
};

const UPLOAD_UUID: &str = "docker-upload-uuid";
const CONTENT_DIGEST: &str = "docker-content-digest";
const INVENTORY_PAGE: usize = 128;

/// Distinguishes scoped OCI writes from publication begun through a member's admin socket.
#[derive(Clone, Copy)]
pub(super) enum WriteAccess {
    Grant(Uuid),
    AdminImport,
}

impl WriteAccess {
    /// Requires a scoped grant for deletion and cross-repository mounts.
    fn grant(self) -> mantissa_registry::Result<Uuid> {
        match self {
            Self::Grant(grant) => Ok(grant),
            Self::AdminImport => Err(Error::Denied),
        }
    }
}

impl RegistryCluster {
    /// Serializes writes at the recorded owner and waits for replica commits before returning 201.
    pub(super) async fn coordinate(
        &self,
        view: ClusterViewId,
        mut placement: RepositoryPlacement,
        access: WriteAccess,
        request: Request,
    ) -> mantissa_registry::Result<Response> {
        let (repository, operation) = Operation::parse(&request)?;
        match access {
            WriteAccess::Grant(grant) => {
                if repository
                    == crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY
                    && request.method() != Method::DELETE
                {
                    return Err(Error::Denied);
                }
                self.verify_grant(view, &repository, &operation, request.method(), grant)?;
            }
            WriteAccess::AdminImport => match (request.method(), &operation) {
                (&Method::PUT, Operation::Manifest(_)) => {}
                (
                    &Method::POST,
                    Operation::Start {
                        digest: Some(_),
                        mount: None,
                    },
                ) => {}
                _ => return Err(Error::Denied),
            },
        }
        if placement.owner != self.state.node {
            return Err(Error::Unavailable);
        }
        self.require_registry_ready(view)?;

        let method = request.method().clone();
        match &operation {
            Operation::Start { .. }
            | Operation::Upload { .. }
            | Operation::DeleteTag(_)
            | Operation::RetireManifest(_) => {}
            Operation::Manifest(_) if method == Method::PUT => {}
            _ => return Err(Error::Unavailable),
        }

        let _writer = self.writer(&repository).lock().await;
        if let Some(current) = self.local_placement(view, &repository)? {
            if current.revision != placement.revision {
                return Err(Error::Unavailable);
            }
            if current.owner != self.state.node {
                return Err(Error::Unavailable);
            }
            if current.required_replicas != placement.required_replicas {
                return Err(Error::Unavailable);
            }
            if !placement.holders.is_subset(&current.holders) {
                return Err(Error::Unavailable);
            }

            placement = current;
        } else {
            self.state
                .catalog
                .install_placement(view, &repository, placement.clone())
                .await
                .map_err(catalog_error)?;
        }

        self.require_writable(view, &repository, &placement)?;
        if let Operation::DeleteTag(tag) = operation {
            return self
                .unlink_tag(view, &repository, &tag, &placement, access.grant()?)
                .await;
        }
        if let Operation::RetireManifest(digest) = operation {
            return self
                .retire_manifest(view, &repository, &placement, digest)
                .await;
        }

        let finalizes = match &operation {
            Operation::Manifest(_) | Operation::Start { .. } => true,
            Operation::Upload { .. } => method == Method::PUT,
            _ => false,
        };
        if finalizes {
            placement = self.expand_placement(view, &repository, &placement).await?;
            self.install_on_holders(view, &repository, &placement)
                .await?;
            self.enforce_full_on_holders(view, &placement).await?;
        }

        let mut response = self
            .stage_request(view, &repository, &operation, access, request)
            .await?;
        if response.status() == StatusCode::CREATED {
            let digest = response
                .headers()
                .get(CONTENT_DIGEST)
                .and_then(|header| header.to_str().ok())
                .ok_or(Error::State("stored content has no digest"))?
                .parse()?;
            self.finish_replication(view, &repository, &operation, &placement, digest)
                .await?;
            if matches!(access, WriteAccess::AdminImport) {
                response.headers_mut().insert(
                    super::import::DURABLE_COPIES,
                    HeaderValue::from(placement.holders.len()),
                );
            }
        }
        self.require_view(view)?;

        self.sign_location(view, &repository, response)
    }

    /// Unlinks a tag on all current image holders before acknowledging the deletion.
    async fn unlink_tag(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
        placement: &RepositoryPlacement,
        grant: Uuid,
    ) -> mantissa_registry::Result<Response> {
        if !self
            .remove_tag_binding(view, repository, tag, grant)
            .await?
        {
            return Err(Error::ManifestUnknown);
        }
        for holder in self.other_holders(placement) {
            let operation = PeerOperation::UnlinkTag {
                placement: placement.clone(),
                repository: repository.to_owned(),
                tag: tag.to_owned(),
                grant,
            };
            let response = self
                .route(
                    holder,
                    view,
                    operation,
                    request(Method::DELETE, "/", Body::empty())?,
                )
                .await?;
            if response.status() != StatusCode::ACCEPTED {
                return Err(Error::Unavailable);
            }
        }
        self.require_view(view)?;

        Ok(StatusCode::ACCEPTED.into_response())
    }

    /// Checks deletion permission at each image holder and keeps the digest publication intact.
    pub(super) async fn remove_tag_binding(
        &self,
        view: ClusterViewId,
        repository: &str,
        tag: &str,
        grant: Uuid,
    ) -> mantissa_registry::Result<bool> {
        let operation = Operation::DeleteTag(tag.to_owned());
        self.verify_grant(view, repository, &operation, &Method::DELETE, grant)?;

        self.state
            .catalog
            .unlink_tag(view, repository, tag)
            .await
            .map_err(catalog_error)
    }

    /// Restores a completed upload on retry or runs the checked OCI request against owner storage.
    async fn stage_request(
        &self,
        view: ClusterViewId,
        repository: &str,
        operation: &Operation,
        access: WriteAccess,
        mut request: Request,
    ) -> mantissa_registry::Result<Response> {
        match operation {
            Operation::Upload {
                id,
                digest: Some(digest),
            } => {
                self.check_blob_write(view, repository, *digest)?;
                let id = id.parse().map_err(|_| Error::UploadUnknown)?;
                if let Some(completed) = self.state.store.completed_upload(repository, id)? {
                    if completed != *digest {
                        return Err(Error::DigestMismatch);
                    }
                    return created_blob(repository, *digest);
                }
            }
            Operation::Start {
                mount: Some((source, digest)),
                digest: upload_digest,
            } => {
                self.check_blob_write(view, repository, *digest)?;
                if self.digest_deleted(view, source, *digest)? {
                    // The local source file can outlive deletion while a reader still has it open.
                    let path = request.uri().path();
                    let upload = match upload_digest {
                        Some(digest) => format!("{path}?digest={digest}"),
                        None => path.to_owned(),
                    };
                    *request.uri_mut() = upload.parse().map_err(io::Error::other)?;

                    return self
                        .store_request(view, repository, operation, request, false)
                        .await;
                }
                if let Some(mounted) = self
                    .mount_from_holder(view, source, repository, *digest, access.grant()?)
                    .await?
                {
                    return Ok(mounted);
                }
            }
            _ => {}
        }

        self.store_request(view, repository, operation, request, false)
            .await
    }

    /// Streams an authorized source blob when the owner cannot mount it locally.
    async fn mount_from_holder(
        &self,
        view: ClusterViewId,
        source: &str,
        repository: &str,
        digest: Digest,
        grant: Uuid,
    ) -> mantissa_registry::Result<Option<Response>> {
        if self.state.store.blob_size(source, digest)?.is_some() {
            return Ok(None);
        }

        let get = request(
            Method::GET,
            &format!("/v2/{source}/blobs/{digest}"),
            Body::empty(),
        )?;
        let response = self
            .read(view, source, ReadAccess::Grant(grant), get)
            .await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }

        let length = response.headers().get(CONTENT_LENGTH).cloned();
        let mut put = request(
            Method::POST,
            &blob_destination(repository, digest),
            response.into_body(),
        )?;
        if let Some(length) = length {
            put.headers_mut().insert(CONTENT_LENGTH, length);
        }
        let response = self.local(put).await;
        if response.status() != StatusCode::CREATED {
            return Err(Error::Unavailable);
        }

        Ok(Some(response))
    }

    /// Replaces the local upload UUID with a signed continuation usable through any member.
    fn sign_location(
        &self,
        view: ClusterViewId,
        repository: &str,
        mut response: Response,
    ) -> mantissa_registry::Result<Response> {
        let Some(session) = response.headers().get(UPLOAD_UUID) else {
            return Ok(response);
        };
        let session = session
            .to_str()
            .map_err(io::Error::other)?
            .parse()
            .map_err(io::Error::other)?;
        let ticket = self.sign_upload(view, repository, session)?;
        let location = format!("/v2/{repository}/blobs/uploads/{ticket}");
        response.headers_mut().insert(
            LOCATION,
            HeaderValue::from_str(&location).map_err(io::Error::other)?,
        );
        response.headers_mut().insert(
            UPLOAD_UUID,
            HeaderValue::from_str(&ticket).map_err(io::Error::other)?,
        );

        Ok(response)
    }

    /// Confirms bytes on every holder before recording a publication or acknowledging a blob.
    async fn finish_replication(
        &self,
        view: ClusterViewId,
        repository: &str,
        operation: &Operation,
        placement: &RepositoryPlacement,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        let replica = ReplicaPlacement::Current(placement.clone());
        let Operation::Manifest(reference) = operation else {
            for holder in self.other_holders(placement) {
                self.copy_blob(view, repository, &replica, holder, digest)
                    .await?;
            }
            return Ok(());
        };

        for holder in self.other_holders(placement) {
            self.copy_manifest_tree(view, repository, &replica, holder, reference, digest)
                .await?;
        }
        for holder in self.other_holders(placement) {
            self.commit_on_holder(view, repository, &replica, holder, reference, digest)
                .await?;
        }
        self.commit_publication(view, repository, reference, digest)
            .await?;
        self.state.catalog.announce(view);

        Ok(())
    }

    /// Verifies that a replica request came from this placement's owner in the current view.
    pub(super) fn authorize_copy(
        &self,
        view: ClusterViewId,
        source: Uuid,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> mantissa_registry::Result<()> {
        validate_repository(repository)?;
        self.require_view(view)?;
        self.state
            .catalog
            .check_placement(placement)
            .map_err(catalog_error)?;
        if source != placement.owner || !placement.holders.contains(&self.state.node) {
            return Err(Error::Unavailable);
        }
        if let Some(previous) = self.local_placement(view, repository)? {
            if previous.revision != placement.revision {
                return Err(Error::Unavailable);
            }
            if previous.owner != placement.owner
                || previous.required_replicas != placement.required_replicas
            {
                return Err(Error::Unavailable);
            }
            if !previous.holders.is_subset(&placement.holders) {
                return Err(Error::Unavailable);
            }
        }

        self.require_writable(view, repository, placement)
    }

    /// Uses the local repository checks to verify and durably install a replica.
    pub(super) async fn accept_replica(
        &self,
        view: ClusterViewId,
        source: Uuid,
        placement: ReplicaPlacement,
        request: Request,
    ) -> mantissa_registry::Result<Response> {
        let (repository, operation) = Operation::parse(&request)?;
        let verify_copy = matches!(
            placement,
            ReplicaPlacement::Replacement(_)
                | ReplicaPlacement::Split { .. }
                | ReplicaPlacement::Restore(_)
        );
        if let (&Method::HEAD, Operation::Blob(digest)) = (request.method(), &operation)
            && verify_copy
        {
            self.authorize_replica(view, source, &repository, &placement)?;
            self.reserve_replica_blob(view, &repository, *digest)
                .await?;
            let status = if self.verify_stored_blob(&repository, *digest).await? {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };

            return Ok(status.into_response());
        }

        let _writer = self
            .writer(&repository)
            .try_lock()
            .map_err(|_| Error::Unavailable)?;
        self.authorize_replica(view, source, &repository, &placement)?;
        match &operation {
            Operation::Blob(digest) if request.method() == Method::HEAD => {
                self.reserve_replica_blob(view, &repository, *digest)
                    .await?;
            }
            Operation::Manifest(_) if matches!(*request.method(), Method::PUT | Method::HEAD) => {}
            Operation::Start {
                digest: Some(digest),
                mount: None,
            } if verify_copy => {
                self.check_blob_write(view, &repository, *digest)?;
                if self.state.store.blob_size(&repository, *digest)?.is_some() {
                    let stream = request
                        .into_body()
                        .into_data_stream()
                        .map_err(io::Error::other);
                    self.state
                        .store
                        .restore_blob(&repository, *digest, StreamReader::new(stream))
                        .await?;
                    self.require_view(view)?;

                    return created_blob(&repository, *digest);
                }
            }
            Operation::Start {
                digest: Some(_),
                mount: None,
            } => {}
            _ => return Err(Error::Unavailable),
        }

        let response = self
            .store_request(view, &repository, &operation, request, true)
            .await?;
        self.require_view(view)?;

        Ok(response)
    }

    /// Checks deletion before local storage can create a new link or manifest reference.
    async fn store_request(
        &self,
        view: ClusterViewId,
        repository: &str,
        operation: &Operation,
        mut request: Request,
        copying: bool,
    ) -> mantissa_registry::Result<Response> {
        match operation {
            Operation::Start {
                digest: Some(digest),
                ..
            } => {
                self.check_blob_write(view, repository, *digest)?;
            }
            Operation::Manifest(_) if request.method() == Method::PUT => {
                let cluster = self.clone();
                let repository = repository.to_owned();
                request.extensions_mut().clear();
                mantissa_registry::check_manifest_write(&mut request, move |digest, metadata| {
                    if copying {
                        cluster.check_blob_write(view, &repository, digest)?;
                    } else {
                        cluster.check_publication_open(view, &repository, digest)?;
                    }
                    for descriptor in metadata.descriptors() {
                        cluster.check_blob_write(view, &repository, descriptor.digest.parse()?)?;
                    }

                    Ok(())
                });

                return Ok(self.local_request(request).await);
            }
            _ => {}
        }

        Ok(self.local(request).await)
    }

    /// Prevents a new blob link or descriptor from using a deleted digest in this repository.
    fn check_blob_write(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        if self.digest_deleted(view, repository, digest)? {
            return Err(Error::Retiring);
        }

        Ok(())
    }

    /// Keeps an unreferenced child available while the owner sends the parent manifest.
    async fn reserve_replica_blob(
        &self,
        view: ClusterViewId,
        repository: &str,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        self.check_blob_write(view, repository, digest)?;

        let store = self.state.store.clone();
        let repository = repository.to_owned();

        tokio::task::spawn_blocking(move || store.reserve_blob_for_replication(&repository, digest))
            .await
            .map_err(io::Error::other)?
    }

    /// Skips replicas that already hold the blob and streams the rest from the verified file.
    pub(super) async fn copy_blob(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &ReplicaPlacement,
        holder: Uuid,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        self.check_blob_write(view, repository, digest)?;

        let operation = PeerOperation::Replica {
            placement: placement.clone(),
        };
        let head = request(
            Method::HEAD,
            &format!("/v2/{repository}/blobs/{digest}"),
            Body::empty(),
        )?;
        let response = self.route(holder, view, operation, head).await?;
        if response.status().is_success() {
            return Ok(());
        }
        if response.status() != StatusCode::NOT_FOUND {
            return Err(Error::Unavailable);
        }

        let blob = self
            .state
            .store
            .open_blob(repository, digest)?
            .ok_or(Error::Unavailable)?;
        let size = blob.size;
        let mut put = request(
            Method::POST,
            &blob_destination(repository, digest),
            Body::from_stream(ReaderStream::new(blob)),
        )?;
        put.headers_mut().insert(CONTENT_LENGTH, header_size(size)?);
        let operation = PeerOperation::Replica {
            placement: placement.clone(),
        };
        let response = self.route(holder, view, operation, put).await?;
        require_created(response)
    }

    /// Transfers only catalog releases and rebuilds their tag and manifest indexes on the target.
    pub(super) async fn copy_retained_releases(
        &self,
        view: ClusterViewId,
        release: &RegistryRepository,
        replica: &ReplicaPlacement,
        holder: Uuid,
    ) -> mantissa_registry::Result<()> {
        let repository = &release.name;
        for digest in &release.manifests {
            self.copy_manifest_tree(
                view,
                repository,
                replica,
                holder,
                &digest.to_string(),
                *digest,
            )
            .await?;
        }
        for (tag, digest) in &release.tags {
            self.copy_manifest_tree(view, repository, replica, holder, tag, *digest)
                .await?;
        }

        Ok(())
    }

    /// Copies missing manifest children before sending their parent with its original bytes.
    pub(super) fn copy_manifest_tree<'a>(
        &'a self,
        view: ClusterViewId,
        repository: &'a str,
        placement: &'a ReplicaPlacement,
        holder: Uuid,
        reference: &'a str,
        digest: Digest,
    ) -> BoxFuture<'a, mantissa_registry::Result<()>> {
        Box::pin(async move {
            self.check_blob_write(view, repository, digest)?;
            let verify_copy = matches!(
                placement,
                ReplicaPlacement::Split { .. } | ReplicaPlacement::Restore(_)
            );
            if verify_copy {
                self.copy_blob(view, repository, placement, holder, digest)
                    .await?;
            }

            let path = format!("/v2/{repository}/manifests/{reference}");
            let head = request(Method::HEAD, &path, Body::empty())?;
            let operation = PeerOperation::Replica {
                placement: placement.clone(),
            };
            let response = self.route(holder, view, operation, head).await?;
            let manifest_present = response.status().is_success();
            if manifest_present {
                let existing = response
                    .headers()
                    .get(CONTENT_DIGEST)
                    .and_then(|header| header.to_str().ok())
                    .and_then(|value| value.parse().ok());
                if existing != Some(digest) {
                    return Err(Error::ImmutableTag);
                }
                if !verify_copy {
                    return Ok(());
                }
            } else if response.status() != StatusCode::NOT_FOUND {
                return Err(Error::Unavailable);
            }

            let source = ManifestReference::Digest(digest);
            let (_, metadata, _) = self
                .state
                .store
                .manifest_info(repository, source)?
                .ok_or(Error::ManifestBlobUnknown)?;
            for descriptor in metadata.config.iter().chain(&metadata.layers) {
                self.copy_blob(
                    view,
                    repository,
                    placement,
                    holder,
                    descriptor.digest.parse()?,
                )
                .await?;
            }
            for child in &metadata.manifests {
                self.copy_manifest_tree(
                    view,
                    repository,
                    placement,
                    holder,
                    &child.digest,
                    child.digest.parse()?,
                )
                .await?;
            }
            if manifest_present {
                return Ok(());
            }

            let manifest = self
                .state
                .store
                .open_manifest(repository, source)?
                .ok_or(Error::ManifestBlobUnknown)?;
            let length = header_size(manifest.body.size)?;
            let media_type =
                HeaderValue::from_str(&manifest.metadata.media_type).map_err(io::Error::other)?;
            let mut put = request(
                Method::PUT,
                &path,
                Body::from_stream(ReaderStream::new(manifest.body)),
            )?;
            put.headers_mut().insert(CONTENT_LENGTH, length);
            put.headers_mut().insert(CONTENT_TYPE, media_type);
            let operation = PeerOperation::Replica {
                placement: placement.clone(),
            };
            let response = self.route(holder, view, operation, put).await?;
            require_created(response)
        })
    }

    /// Persists a replica's publication record after the owner has confirmed its copies.
    pub(super) async fn commit_on_holder(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &ReplicaPlacement,
        holder: Uuid,
        reference: &str,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        let commit = PeerOperation::Commit {
            repository: repository.to_owned(),
            placement: placement.clone(),
            reference: reference.to_owned(),
            digest,
        };
        let response = self
            .route(
                holder,
                view,
                commit,
                request(Method::PUT, "/", Body::empty())?,
            )
            .await?;
        if !response.status().is_success() {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Validates the exact durable local manifest before writing its catalog record.
    pub(super) async fn commit_publication(
        &self,
        view: ClusterViewId,
        repository: &str,
        reference: &str,
        digest: Digest,
    ) -> mantissa_registry::Result<()> {
        self.require_view(view)?;
        let tag = match reference.parse::<Digest>() {
            Ok(expected) if expected == digest => None,
            Ok(_) => return Err(Error::DigestMismatch),
            Err(_) => Some(reference),
        };
        let reference = tag.map_or(ManifestReference::Digest(digest), ManifestReference::Tag);
        let (actual, _, _) = self
            .state
            .store
            .manifest_info(repository, reference)?
            .ok_or(Error::ManifestBlobUnknown)?;
        if actual != digest {
            return Err(Error::DigestMismatch);
        }

        self.state
            .catalog
            .stage_publication(view, repository, tag, digest)
            .await
            .map_err(catalog_error)?;

        Ok(())
    }

    /// Backfills existing content and release records before a provisional placement grows.
    pub(super) async fn copy_repository(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &ReplicaPlacement,
        holder: Uuid,
    ) -> mantissa_registry::Result<()> {
        let catalog = &self.state.catalog;
        let deletions = catalog
            .repository_deletions(view, repository)
            .map_err(catalog_error)?;
        for (digest, replicated) in deletions {
            let image = RetiredImage {
                repository: repository.to_owned(),
                digest,
            };
            self.copy_deletion(view, image, placement, holder, replicated)
                .await?;
        }

        let mut cursor = None;
        loop {
            let members =
                self.state
                    .store
                    .repository_members(repository, cursor, INVENTORY_PAGE)?;
            if members.is_empty() {
                break;
            }
            cursor = members.last().copied();
            for digest in members {
                self.require_view(view)?;
                let publication = catalog
                    .publication_state(view, repository, digest)
                    .map_err(catalog_error)?;
                let retiring = match publication {
                    Some(PublicationState::Published) => false,
                    Some(PublicationState::Retiring) => true,
                    Some(PublicationState::Deleted) => continue,
                    None => {
                        self.copy_blob(view, repository, placement, holder, digest)
                            .await?;
                        continue;
                    }
                };

                let reference = digest.to_string();
                self.copy_manifest_tree(view, repository, placement, holder, &reference, digest)
                    .await?;
                if retiring {
                    self.retire_on_holder(view, repository, placement, holder, digest)
                        .await?;
                } else {
                    self.commit_on_holder(view, repository, placement, holder, &reference, digest)
                        .await?;
                }
            }
        }

        self.copy_tags(view, repository, placement, holder).await
    }

    /// Recreates each published version only when the copied digest has a durable catalog record.
    async fn copy_tags(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &ReplicaPlacement,
        holder: Uuid,
    ) -> mantissa_registry::Result<()> {
        let mut cursor: Option<String> = None;
        loop {
            let Some(tags) =
                self.state
                    .store
                    .tags(repository, cursor.as_deref(), INVENTORY_PAGE)?
            else {
                return Ok(());
            };
            if tags.is_empty() {
                return Ok(());
            }

            cursor = tags.last().cloned();
            for tag in tags {
                let digest = self
                    .state
                    .catalog
                    .resolve_tag(view, repository, &tag)
                    .map_err(catalog_error)?;
                if let Some(digest) = digest {
                    self.copy_manifest_tree(view, repository, placement, holder, &tag, digest)
                        .await?;
                    self.commit_on_holder(view, repository, placement, holder, &tag, digest)
                        .await?;
                }
            }
        }
    }
}

/// Builds a digest-addressed upload path used by both imports and replica transfers.
pub(super) fn blob_destination(repository: &str, digest: Digest) -> String {
    format!("/v2/{repository}/blobs/uploads/?digest={digest}")
}

/// Provides the ordinary OCI success response for a resumed blob finalization.
fn created_blob(repository: &str, digest: Digest) -> mantissa_registry::Result<Response> {
    let location = format!("/v2/{repository}/blobs/{digest}");
    Ok(Response::builder()
        .status(StatusCode::CREATED)
        .header(CONTENT_DIGEST, digest.to_string())
        .header(LOCATION, location)
        .body(Body::empty())
        .map_err(io::Error::other)?)
}

/// Supplies the known verified length to the receiving holder's upload admission.
fn header_size(size: u64) -> mantissa_registry::Result<HeaderValue> {
    HeaderValue::from_str(&size.to_string()).map_err(|error| io::Error::other(error).into())
}

/// Requires an actual storage acknowledgement before the owner advances publication.
fn require_created(response: Response) -> mantissa_registry::Result<()> {
    match response.status() {
        StatusCode::CREATED => Ok(()),
        StatusCode::CONFLICT => Err(Error::ImmutableTag),
        _ => Err(Error::Unavailable),
    }
}
