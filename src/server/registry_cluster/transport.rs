use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use futures::StreamExt;
use http::header::{AUTHORIZATION, CONNECTION, HOST};
use http::{HeaderValue, StatusCode};
use hyper::client::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use mantissa_net::noise::{NoiseStream, client_handshake_registry};
use mantissa_net::tcp_secure::RegistryStreamHandler;
use mantissa_registry::{Digest, Error, registry_error, validate_repository};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use uuid::Uuid;

use super::deletion::DeletionPhase;
use super::retirement_check::RetirementCheckPhase;
use super::{RegistryCluster, RetiredImage};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{HolderReplacement, RepositoryPlacement};

const CONTEXT: &str = "mantissa-registry-context";
const MAX_CONTEXT_BYTES: usize = 8192;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const TRANSFER_LIMIT: Duration = Duration::from_secs(3600);

#[derive(Serialize, Deserialize)]
struct Context {
    source: Uuid,
    view: ClusterViewId,
    operation: PeerOperation,
}

/// Separates ordinary replication from a copy that prepares a different holder set.
#[derive(Clone, Serialize, Deserialize)]
pub(super) enum ReplicaPlacement {
    Current(RepositoryPlacement),
    Replacement(HolderReplacement),
    Split {
        operation: Uuid,
        target: ClusterViewId,
        placement: RepositoryPlacement,
    },
    Restore(RepositoryPlacement),
}

/// The holder rechecks a public grant or accepts an internal read from an authenticated member.
#[derive(Clone, Copy, Serialize, Deserialize)]
pub(super) enum ReadAccess {
    Grant(Uuid),
    Managed,
}

#[derive(Serialize, Deserialize)]
pub(super) enum PeerOperation {
    Lookup {
        repository: String,
    },
    Coordinate {
        placement: RepositoryPlacement,
        grant: Uuid,
    },
    Import {
        placement: RepositoryPlacement,
    },
    ConfirmSnapshot {
        placement: RepositoryPlacement,
        source: crate::images::SnapshotSource,
    },
    ConfirmGuest {
        digest: Digest,
        selected: bool,
    },
    Read {
        placement: RepositoryPlacement,
        access: ReadAccess,
    },
    CacheRead {
        placement: RepositoryPlacement,
        access: ReadAccess,
    },
    RepairRead {
        placement: RepositoryPlacement,
    },
    Replica {
        placement: ReplicaPlacement,
    },
    Commit {
        placement: ReplicaPlacement,
        repository: String,
        reference: String,
        digest: Digest,
    },
    Install {
        placement: RepositoryPlacement,
        repository: String,
    },
    UnlinkTag {
        placement: RepositoryPlacement,
        repository: String,
        tag: String,
        grant: Uuid,
    },
    RetireManifest {
        placement: ReplicaPlacement,
        repository: String,
        digest: Digest,
    },
    WaitForRetirementSubmissions {
        placement: RepositoryPlacement,
        repository: String,
        digest: Digest,
    },
    CheckRetirementReferences {
        fingerprint: [u8; 32],
        phase: RetirementCheckPhase,
    },
    FinalizeRetirement {
        image: RetiredImage,
        fingerprint: [u8; 32],
    },
    RecordDeletion {
        image: RetiredImage,
        placement: RepositoryPlacement,
        phase: DeletionPhase,
    },
    CopyDeletion {
        image: RetiredImage,
        placement: ReplicaPlacement,
        replicated: bool,
    },
    FreezeSplit {
        operation: Uuid,
    },
    StageSplitRepository {
        operation: Uuid,
        target: ClusterViewId,
        repository: String,
        placement: RepositoryPlacement,
    },
    StageSplitCatalog {
        operation: Uuid,
    },
    RestoreRepository {
        repository: String,
        placement: RepositoryPlacement,
    },
    Activate {
        replacement: HolderReplacement,
        repository: String,
    },
    Durability {
        replicas: u16,
    },
}

impl RegistryCluster {
    /// Attaches the registry to the ordinary peer listener with its own transfer permits.
    pub(in crate::server) fn peer_listener(&self) -> RegistryStreamHandler {
        let cluster = self.clone();
        std::sync::Arc::new(move |key, stream| {
            let Ok(permit) = cluster.state.inbound.clone().try_acquire_owned() else {
                return;
            };
            let cluster = cluster.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let _ = tokio::time::timeout(TRANSFER_LIMIT, cluster.serve_peer(key, stream)).await;
            });
        })
    }

    /// Reuses streaming HTTP framing inside Noise without exposing a second network listener.
    async fn serve_peer(&self, key: [u8; 32], stream: NoiseStream) -> Result<(), hyper::Error> {
        let cluster = self.clone();
        let handler = service_fn(move |request: http::Request<hyper::body::Incoming>| {
            let cluster = cluster.clone();
            async move {
                let answer = cluster
                    .authenticated_peer(key, request.map(Body::new))
                    .await;
                Ok::<_, std::convert::Infallible>(answer.unwrap_or_else(registry_error))
            }
        });

        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .timer(TokioTimer::new())
            .header_read_timeout(CONNECT_TIMEOUT)
            .serve_connection(TokioIo::new(stream), handler)
            .await
    }

    /// Accepts only the node identity proven by Noise and its current view.
    async fn authenticated_peer(
        &self,
        key: [u8; 32],
        mut request: Request,
    ) -> mantissa_registry::Result<Response> {
        let context = request
            .headers_mut()
            .remove(CONTEXT)
            .ok_or(Error::Unavailable)?;
        if context.len() > MAX_CONTEXT_BYTES {
            return Err(Error::Unavailable);
        }

        let context: Context = serde_json::from_slice(context.as_bytes())?;
        let peer = self.member(context.view, context.source)?;
        if peer.noise_static_pub != key {
            return Err(Error::Unavailable);
        }

        let view = context.view;
        let request = request.map(|body| self.fence_body(view, body));
        let response = self
            .peer_operation(view, context.source, context.operation, request)
            .await?;

        Ok(response.map(|body| self.fence_body(view, body)))
    }

    /// Stops a streaming request or response if its view changes before the next frame.
    pub(super) fn fence_body(&self, view: ClusterViewId, body: Body) -> Body {
        let cluster = self.clone();
        Body::from_stream(body.into_data_stream().map(move |frame| {
            cluster.require_view(view).map_err(std::io::Error::other)?;
            frame.map_err(std::io::Error::other)
        }))
    }

    /// Runs a scoped request on a holder, using the same operations for local and remote holders.
    pub(super) async fn route(
        &self,
        node: Uuid,
        view: ClusterViewId,
        operation: PeerOperation,
        mut request: Request,
    ) -> mantissa_registry::Result<Response> {
        self.require_view(view)?;
        if node == self.state.node {
            return Box::pin(self.peer_operation(view, node, operation, request)).await;
        }

        let permit = self
            .state
            .outbound
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::Unavailable)?;
        let peer = self.member(view, node)?;
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect(&peer.address).await?;
            client_handshake_registry(tcp, &self.state.noise_keys, &peer.noise_static_pub).await
        })
        .await
        .map_err(transfer_error)?
        .map_err(transfer_error)?;
        let (mut sender, connection) = http1::handshake(TokioIo::new(stream))
            .await
            .map_err(transfer_error)?;
        tokio::spawn(async move {
            let _permit = permit;
            let _ = tokio::time::timeout(TRANSFER_LIMIT, connection).await;
        });

        let context = serde_json::to_vec(&Context {
            source: self.state.node,
            view,
            operation,
        })?;
        let headers = request.headers_mut();
        headers.remove(AUTHORIZATION);
        headers.insert(HOST, HeaderValue::from_static("mantissa-registry"));
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        headers.insert(
            CONTEXT,
            HeaderValue::from_bytes(&context).map_err(transfer_error)?,
        );

        let response = sender.send_request(request).await.map_err(transfer_error)?;
        Ok(response.map(Body::new))
    }

    /// Dispatches authenticated peer operations after checking their repository and placement.
    async fn peer_operation(
        &self,
        view: ClusterViewId,
        source: Uuid,
        operation: PeerOperation,
        request: Request,
    ) -> mantissa_registry::Result<Response> {
        self.require_view(view)?;
        let _mutation = if operation.changes_repository() {
            Some(self.registry_mutation(view)?)
        } else {
            None
        };

        match operation {
            PeerOperation::Lookup { repository } => {
                validate_repository(&repository)?;
                let placement = self.local_placement(view, &repository)?;
                Ok(axum::Json(placement).into_response())
            }
            PeerOperation::Coordinate { placement, grant } => {
                self.coordinate(
                    view,
                    placement,
                    super::publication::WriteAccess::Grant(grant),
                    request,
                )
                .await
            }
            PeerOperation::Import { placement } => {
                self.coordinate(
                    view,
                    placement,
                    super::publication::WriteAccess::AdminImport,
                    request,
                )
                .await
            }
            PeerOperation::ConfirmSnapshot { placement, source } => {
                self.confirm_snapshot(view, placement, source, request)
                    .await
            }
            PeerOperation::ConfirmGuest { digest, selected } => {
                self.confirm_guest(view, digest, selected)
            }
            PeerOperation::Read { placement, access } => {
                self.serve_read(view, placement, access, request).await
            }
            PeerOperation::CacheRead { placement, access } => {
                self.serve_cached_read(view, placement, access, request)
                    .await
            }
            PeerOperation::RepairRead { placement } => {
                self.serve_repair(view, source, placement, request).await
            }
            PeerOperation::Replica { placement } => {
                self.accept_replica(view, source, placement, request).await
            }
            PeerOperation::Commit {
                placement,
                repository,
                reference,
                digest,
            } => {
                let _writer = self
                    .writer(&repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_replica(view, source, &repository, &placement)?;
                self.commit_publication(view, &repository, &reference, digest)
                    .await?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::Install {
                placement,
                repository,
            } => {
                let _writer = self
                    .writer(&repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_copy(view, source, &repository, &placement)?;
                self.state
                    .catalog
                    .install_placement(view, &repository, placement)
                    .await
                    .map_err(super::catalog_error)?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::Activate {
                replacement,
                repository,
            } => {
                let _writer = self
                    .writer(&repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_replacement(view, source, &repository, &replacement)?;
                self.state
                    .catalog
                    .replace_placement(view, &repository, &replacement)
                    .await
                    .map_err(super::catalog_error)?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::UnlinkTag {
                placement,
                repository,
                tag,
                grant,
            } => {
                let _writer = self
                    .writer(&repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_copy(view, source, &repository, &placement)?;
                if !self
                    .remove_tag_binding(view, &repository, &tag, grant)
                    .await?
                {
                    return Err(Error::ManifestUnknown);
                }

                Ok(StatusCode::ACCEPTED.into_response())
            }
            PeerOperation::RetireManifest {
                placement,
                repository,
                digest,
            } => {
                let _writer = self
                    .writer(&repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_replica(view, source, &repository, &placement)?;
                self.record_retirement(view, &repository, digest).await?;

                Ok(StatusCode::ACCEPTED.into_response())
            }
            PeerOperation::WaitForRetirementSubmissions {
                placement,
                repository,
                digest,
            } => {
                self.authorize_copy(view, source, &repository, &placement)?;
                self.confirm_retirement_submissions(view, &repository, digest)
                    .await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::CheckRetirementReferences { fingerprint, phase } => {
                self.serve_retirement_check(view, fingerprint, phase, request.into_body())
                    .await
            }
            PeerOperation::FinalizeRetirement { image, fingerprint } => {
                self.finalize_retirement(view, image, fingerprint, request.into_body())
                    .await
            }
            PeerOperation::RecordDeletion {
                image,
                placement,
                phase,
            } => {
                self.record_deletion_on_holder(
                    view,
                    source,
                    image,
                    placement,
                    phase,
                    request.into_body(),
                )
                .await
            }
            PeerOperation::CopyDeletion {
                image,
                placement,
                replicated,
            } => {
                let _writer = self
                    .writer(&image.repository)
                    .try_lock()
                    .map_err(|_| Error::Unavailable)?;
                self.authorize_replica(view, source, &image.repository, &placement)?;
                self.save_deletion(view, &image, replicated).await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::FreezeSplit { operation } => {
                self.freeze_split(view, operation).await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::StageSplitRepository {
                operation,
                target,
                repository,
                placement,
            } => {
                self.stage_split_repository(view, operation, target, &repository, placement)
                    .await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::StageSplitCatalog { operation } => {
                self.stage_local_split_catalog(view, operation).await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::Durability { replicas } => {
                if !(1..=32).contains(&replicas) {
                    return Err(Error::Unavailable);
                }

                self.state
                    .catalog
                    .require_full_replication(view, replicas)
                    .await
                    .map_err(super::catalog_error)?;
                Ok(StatusCode::NO_CONTENT.into_response())
            }
            PeerOperation::RestoreRepository {
                repository,
                placement,
            } => {
                self.serve_repository_restore(view, source, &repository, placement)
                    .await?;

                Ok(StatusCode::NO_CONTENT.into_response())
            }
        }
    }
}

impl PeerOperation {
    /// Takes the publication pause before an ordinary write can change split inputs.
    fn changes_repository(&self) -> bool {
        match self {
            Self::Coordinate { .. }
            | Self::Import { .. }
            | Self::ConfirmSnapshot { .. }
            | Self::Commit { .. }
            | Self::Install { .. }
            | Self::Activate { .. }
            | Self::UnlinkTag { .. }
            | Self::RetireManifest { .. }
            | Self::FinalizeRetirement { .. }
            | Self::RecordDeletion { .. }
            | Self::CopyDeletion { .. }
            | Self::Durability { .. } => true,
            Self::Replica { placement } => matches!(
                placement,
                ReplicaPlacement::Current(_) | ReplicaPlacement::Replacement(_)
            ),
            _ => false,
        }
    }
}

/// Leaves an interrupted peer operation retryable without exposing the network error in OCI.
fn transfer_error(error: impl std::fmt::Display) -> Error {
    tracing::debug!(%error, "registry peer transfer interrupted");
    Error::Unavailable
}
