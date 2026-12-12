//! Publish a saved disk through the same owner and holders as OCI imports.

use anyhow::{Result, ensure};
use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, StatusCode};
use mantissa_registry::{Digest, Error, ManifestReference, Operation};
use tokio::io::AsyncReadExt;
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::{ImportedImage, import_confirmation, is_snapshot_repository, parse_destination};
use crate::cluster::ClusterViewId;
use crate::images::config::MAX_CONFIG_BYTES;
use crate::images::{SnapshotSource, StagedSnapshot};
use crate::secrets::types::SecretCiphertext;
use crate::server::registry_cluster::placement::Lookup;
use crate::server::registry_cluster::publication::{WriteAccess, blob_destination};
use crate::server::registry_cluster::transport::PeerOperation;
use crate::server::registry_cluster::{RegistryCluster, request};
use crate::store::replicated::registry_catalog::RepositoryPlacement;

impl RegistryCluster {
    /// Resolve a lost reply before polling the staging future. The session can
    /// already have replaced or discarded its disk when the caller retries.
    pub(crate) async fn publish_snapshot(
        &self,
        view: ClusterViewId,
        name: &str,
        source: SnapshotSource,
        stage: impl Future<Output = Result<StagedSnapshot>>,
    ) -> Result<ImportedImage> {
        let (repository, tag) = parse_destination(name)?;
        ensure!(
            is_snapshot_repository(repository),
            "use snapshots/<repository>:<tag> for a snapshot"
        );
        let _import = self.begin_import(view)?;

        let path = format!("/v2/{repository}/manifests/{tag}");
        match self.find_placement(view, repository).await? {
            Lookup::Found(placement) => {
                let owner = placement.owner;
                let operation = PeerOperation::ConfirmSnapshot { placement, source };
                let probe = request(Method::PUT, &path, Body::empty())?;
                let response = self.route(owner, view, operation, probe).await?;
                if response.status() != StatusCode::NOT_FOUND {
                    let (digest, copies) = import_confirmation(response).await?;
                    self.require_view(view)?;

                    return Ok(snapshot_reference(repository, digest, copies));
                }
            }
            Lookup::Uncertain => anyhow::bail!("snapshot publication could not be confirmed"),
            Lookup::Absent => {}
        }

        let snapshot = stage.await?;
        ensure!(
            snapshot.source == source,
            "staged disk does not match the requested snapshot source"
        );

        let bytes =
            snapshot.layer.size + snapshot.config.len() as u64 + snapshot.manifest.len() as u64;
        let target = self.import_destination(view, repository, bytes).await?;

        let config = Digest::of(&snapshot.config);
        let disk = tokio::fs::File::from_std(snapshot.disk);
        let layer = Body::from_stream(ReaderStream::new(disk));
        for (digest, size, body) in [
            (
                config,
                snapshot.config.len() as u64,
                Body::from(snapshot.config),
            ),
            (snapshot.layer.digest.parse()?, snapshot.layer.size, layer),
        ] {
            let path = blob_destination(repository, digest);
            let upload = Request::post(path)
                .header(CONTENT_LENGTH, size)
                .body(body)?;
            self.publish_import_part(&target, digest, upload).await?;
        }

        // A snapshot has no child manifests or attachments. One tagged PUT
        // commits the digest and tag together after both blobs are durable.
        let digest = Digest::of(&snapshot.manifest);
        let manifest = Request::put(path)
            .header(CONTENT_TYPE, "application/vnd.oci.image.manifest.v1+json")
            .header(CONTENT_LENGTH, snapshot.manifest.len())
            .body(Body::from(snapshot.manifest))?;
        let copies = self.publish_import_part(&target, digest, manifest).await?;
        self.require_view(view)?;

        Ok(snapshot_reference(repository, digest, copies))
    }

    /// Read the key ID from the same encrypted configuration that a child will
    /// open. Each holder records it with the digest before acknowledging the PUT.
    pub(in crate::server::registry_cluster) async fn snapshot_key_id(
        &self,
        repository: &str,
        manifest: &mantissa_registry::ManifestMetadata,
    ) -> mantissa_registry::Result<Option<Uuid>> {
        if !is_snapshot_repository(repository) {
            return Ok(None);
        }

        let config = manifest
            .config
            .as_ref()
            .ok_or(Error::Manifest("missing snapshot config"))?;
        if config.size > MAX_CONFIG_BYTES {
            return Err(Error::Manifest("snapshot config exceeds size limit"));
        }

        let digest = config.digest.parse()?;
        let blob = self
            .state
            .store
            .open_blob(repository, digest)?
            .ok_or(Error::ManifestBlobUnknown)?;
        let mut bytes = Vec::new();
        blob.take(config.size + 1).read_to_end(&mut bytes).await?;
        if bytes.len() as u64 != config.size || Digest::of(&bytes) != digest {
            return Err(Error::DigestMismatch);
        }

        let envelope: SecretCiphertext = serde_json::from_slice(&bytes)
            .map_err(|_| Error::Manifest("invalid snapshot config"))?;

        Ok(Some(envelope.master_key_id))
    }

    /// The owner may have stored the tag before a replica or the caller lost
    /// its connection. Replay those exact manifest bytes through the usual
    /// publication checks to finish replication and count current holders.
    pub(in crate::server::registry_cluster) async fn confirm_snapshot(
        &self,
        view: ClusterViewId,
        placement: RepositoryPlacement,
        source: SnapshotSource,
        probe: Request,
    ) -> mantissa_registry::Result<Response> {
        let (repository, operation) = Operation::parse(&probe)?;
        let Operation::Manifest(tag) = operation else {
            return Err(Error::Denied);
        };
        if !is_snapshot_repository(&repository) || placement.owner != self.state.node {
            return Err(Error::Denied);
        }

        self.require_registry_ready(view)?;
        let Some(stored) = self
            .state
            .store
            .open_manifest(&repository, ManifestReference::Tag(&tag))?
        else {
            return Ok(StatusCode::NOT_FOUND.into_response());
        };
        if !source.matches(&stored.metadata) {
            return Err(Error::ImmutableTag);
        }

        // Release the read slot before asking the registry to accept a write.
        // Verify the stored bytes before reusing the tag's source metadata.
        let mut bytes = Vec::new();
        stored
            .body
            .take(mantissa_registry::MAX_MANIFEST_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if Digest::of(&bytes) != stored.digest {
            return Err(Error::DigestMismatch);
        }

        let upload = Request::put(probe.uri())
            .header(CONTENT_TYPE, stored.metadata.media_type)
            .header(CONTENT_LENGTH, bytes.len())
            .body(Body::from(bytes))
            .map_err(std::io::Error::other)?;

        self.coordinate(view, placement, WriteAccess::AdminImport, upload)
            .await
    }
}

/// Keep callers independent of tag removal after the registry acknowledges publication.
fn snapshot_reference(repository: &str, digest: Digest, copies: u16) -> ImportedImage {
    ImportedImage {
        reference: format!("cluster://{repository}@{digest}"),
        digest,
        copies,
    }
}
