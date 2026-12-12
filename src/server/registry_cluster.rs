//! Routes OCI requests to the holders named in the active registry catalog.

mod cache;
mod deletion;
mod guest;
mod import;
mod merge;
mod placement;
mod publication;
mod references;
mod replacement;
mod restore;
mod retirement;
mod retirement_check;
mod runtime_reads;
mod scrub;
mod split;
#[cfg(test)]
mod tests;
mod tickets;
mod transport;

use std::io;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::Router;
use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use ed25519_dalek::SigningKey;
use http::Method;
use mantissa_net::noise::NoiseKeys;
use mantissa_registry::{
    ClusterHandler, ContentStore, Error, GrantReader, Operation, registry_error,
};
use mantissa_store::uuid_key::UuidKey;
use tokio::sync::{Mutex, RwLock, Semaphore};
use tower::ServiceExt;
use uuid::Uuid;

use crate::cluster::{ClusterViewId, ClusterViewState};
use crate::secrets::crypto::SecretKeyring;
use crate::store::replicated::cluster_operations::ClusterOperationStore;
use crate::store::replicated::peers::PeersStore;
use crate::store::replicated::registry_catalog::RegistryCatalog;
pub(crate) use crate::store::replicated::registry_catalog::is_snapshot_repository;
use crate::topology::peers::PeerValue;
use crate::workload::manager::WorkloadSubmissions;

use self::transport::{PeerOperation, ReadAccess};
pub(super) use guest::GuestInstallSource;
pub(crate) use import::ImportedImage;
pub(crate) use merge::RegistryMergeMember;
pub(super) use references::{RetiredImage, RetirementReferences};
pub(super) use retirement_check::MAX_RETIREMENT_CHECK_IMAGES;

const REPOSITORY_LOCKS: usize = 64;
const UPLOAD_EXPIRY_INTERVAL: Duration = Duration::from_secs(30);
const UPLOAD_EXPIRY_BATCH: usize = 64;

#[derive(Clone)]
pub(crate) struct RegistryCluster {
    state: Arc<RegistryClusterState>,
}

pub(super) struct RegistryClusterDependencies {
    pub node: Uuid,
    pub signing_key: SigningKey,
    pub noise_keys: Arc<NoiseKeys>,
    pub view: ClusterViewState,
    pub catalog: RegistryCatalog,
    pub keyring: Arc<RwLock<SecretKeyring>>,
    pub peers: PeersStore,
    pub operations: ClusterOperationStore,
    pub health: Arc<mantissa_health::HealthMonitor>,
    pub workload_submissions: WorkloadSubmissions,
    pub retirement_references: RetirementReferences,
}

struct RegistryClusterState {
    node: Uuid,
    signing_key: SigningKey,
    noise_keys: Arc<NoiseKeys>,
    view: ClusterViewState,
    catalog: RegistryCatalog,
    keyring: Arc<RwLock<SecretKeyring>>,
    peers: PeersStore,
    operations: ClusterOperationStore,
    mutations: RwLock<()>,
    health: Arc<mantissa_health::HealthMonitor>,
    workload_submissions: WorkloadSubmissions,
    retirement_references: RetirementReferences,
    retirement_scan: Arc<Semaphore>,
    image_import: Semaphore,
    docker_pulls: runtime_reads::DockerPullAccess,
    store: ContentStore,
    local: Router,
    inbound: Arc<Semaphore>,
    outbound: Arc<Semaphore>,
    writers: [Mutex<()>; REPOSITORY_LOCKS],
    cache: cache::LayerCache,
    #[cfg(feature = "testkit")]
    holder_blob_reads: std::sync::atomic::AtomicUsize,
    #[cfg(all(test, feature = "firecracker-tests"))]
    worker_reads: parking_lot::Mutex<std::collections::BTreeMap<mantissa_registry::Digest, usize>>,
}

impl RegistryCluster {
    /// Each member must be able to open the snapshots in its frozen catalog.
    /// Merge grants the other view access only after both sides pass this check.
    async fn check_snapshot_keys(&self, view: ClusterViewId) -> mantissa_registry::Result<()> {
        let ids = self
            .state
            .catalog
            .snapshot_key_ids(view)
            .map_err(catalog_error)?;
        let keyring = self.state.keyring.read().await.clone();
        keyring.snapshot_keys(ids).await?;

        Ok(())
    }

    /// Holds one content store and the membership state used by both OCI and peer transfers.
    pub(super) fn new(store: ContentStore, deps: RegistryClusterDependencies) -> Self {
        let cache = cache::LayerCache::new(deps.catalog.read_cache_bytes());
        let state = Arc::new(RegistryClusterState {
            node: deps.node,
            signing_key: deps.signing_key,
            noise_keys: deps.noise_keys,
            view: deps.view,
            catalog: deps.catalog,
            keyring: deps.keyring,
            peers: deps.peers,
            operations: deps.operations,
            mutations: RwLock::new(()),
            health: deps.health,
            workload_submissions: deps.workload_submissions,
            retirement_references: deps.retirement_references,
            retirement_scan: Arc::new(Semaphore::new(1)),
            image_import: Semaphore::new(1),
            docker_pulls: runtime_reads::DockerPullAccess::default(),
            local: mantissa_registry::local_router(store.clone()),
            store,
            inbound: Arc::new(Semaphore::new(64)),
            outbound: Arc::new(Semaphore::new(64)),
            writers: std::array::from_fn(|_| Mutex::new(())),
            cache,
            #[cfg(feature = "testkit")]
            holder_blob_reads: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(all(test, feature = "firecracker-tests"))]
            worker_reads: Default::default(),
        });

        Self { state }
    }

    /// Delegates validated OCI operations after the public listener has checked their grant.
    pub(super) fn handler(&self) -> ClusterHandler {
        let cluster = self.clone();
        Arc::new(move |repository, operation, grant, request| {
            let cluster = cluster.clone();
            Box::pin(async move {
                cluster
                    .ingress(repository, operation, grant, request)
                    .await
                    .unwrap_or_else(registry_error)
            })
        })
    }

    /// Counts full blob reads at this holder for the distributed cache regression test.
    #[cfg(feature = "testkit")]
    pub(super) fn holder_blob_reads(&self) -> usize {
        self.state
            .holder_blob_reads
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Count disk transfers to this worker independently of registry cache
    /// fills, which can serve several workers from one holder request.
    #[cfg(all(test, feature = "firecracker-tests"))]
    pub(super) fn worker_reads(&self, digest: mantissa_registry::Digest) -> usize {
        self.state
            .worker_reads
            .lock()
            .get(&digest)
            .copied()
            .unwrap_or_default()
    }

    /// Runs local expiry and file checks independently of transfers that add image holders.
    pub(super) async fn maintain(&self) {
        tokio::join!(
            self.complete_bootstrap(),
            self.scrub(),
            self.clean_uploads(),
            self.reclaim_deleted_files(),
        );
    }

    /// Returns disk space from abandoned sessions and completed blobs without a manifest.
    async fn clean_uploads(&self) {
        let mut timer = tokio::time::interval(UPLOAD_EXPIRY_INTERVAL);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            timer.tick().await;
            let store = self.state.store.clone();
            let cleanup = tokio::task::spawn_blocking(move || {
                let now = SystemTime::now();
                store.expire_uploads(now, UPLOAD_EXPIRY_BATCH)?;
                store.expire_unreferenced_blobs(now, UPLOAD_EXPIRY_BATCH)
            });
            match cleanup.await {
                Ok(Ok(_)) => {}
                Ok(Err(error)) => {
                    tracing::warn!(%error, "registry upload cleanup could not finish")
                }
                Err(error) => tracing::warn!(%error, "registry upload cleanup task failed"),
            }
        }
    }

    /// Reject ordinary pushes before allocating a repository and again on
    /// the owner. Only the trusted publishers can bind these tags to content.
    fn check_external_write(repository: &str, method: &Method) -> mantissa_registry::Result<()> {
        use crate::store::replicated::registry_catalog::MANAGED_GUEST_REPOSITORY;

        if method != Method::DELETE
            && (is_snapshot_repository(repository) || repository == MANAGED_GUEST_REPOSITORY)
        {
            return Err(Error::Denied);
        }

        Ok(())
    }

    /// Routes writes through the recorded owner and tries surviving holders for reads.
    async fn ingress(
        &self,
        repository: String,
        operation: Operation,
        grant: Uuid,
        mut request: Request,
    ) -> mantissa_registry::Result<Response> {
        if self.state.catalog.recovery_pending() {
            return Err(Error::Unavailable);
        }
        let view = self.state.view.active_view();
        let method = request.method().clone();
        let is_write = match &operation {
            Operation::Start { .. }
            | Operation::Upload { .. }
            | Operation::DeleteTag(_)
            | Operation::RetireManifest(_) => true,
            Operation::Manifest(_) => method == Method::PUT,
            _ => false,
        };

        if !is_write {
            let access = match self.docker_pull_grant(&view.to_string(), grant) {
                Some(runtime)
                    if runtime.authorizes(&repository, mantissa_registry::Action::Pull) =>
                {
                    ReadAccess::Managed
                }
                Some(_) => return Err(Error::Denied),
                None => ReadAccess::Grant(grant),
            };
            return self.read(view, &repository, access, request).await;
        }

        Self::check_external_write(&repository, &method)?;

        let ticket = match &operation {
            Operation::Upload { id, .. } => Some(self.open_upload_ticket(id, view, &repository)?),
            _ => None,
        };
        let requires_repository = matches!(
            operation,
            Operation::DeleteTag(_) | Operation::RetireManifest(_)
        );
        let placement = match self.find_placement(view, &repository).await? {
            placement::Lookup::Found(placement) => placement,
            placement::Lookup::Absent if ticket.is_some() => return Err(Error::UploadUnknown),
            placement::Lookup::Uncertain if ticket.is_some() => return Err(Error::Unavailable),
            placement::Lookup::Absent if requires_repository => {
                return Err(Error::RepositoryUnknown);
            }
            placement::Lookup::Uncertain if requires_repository => {
                return Err(Error::Unavailable);
            }
            _ => {
                let needed_bytes = request
                    .headers()
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|value| value.to_str().ok())
                    .and_then(|value| value.parse().ok())
                    .unwrap_or_default();
                self.allocate(view, &repository, needed_bytes).await?
            }
        };

        if let Some(ticket) = ticket {
            if ticket.owner != placement.owner {
                return Err(Error::UploadUnknown);
            }
            let query = request
                .uri()
                .query()
                .map(|query| format!("?{query}"))
                .unwrap_or_default();
            *request.uri_mut() =
                format!("/v2/{repository}/blobs/uploads/{}{query}", ticket.session)
                    .parse()
                    .map_err(io::Error::other)?;
        }

        let owner = placement.owner;
        let command = PeerOperation::Coordinate { placement, grant };
        self.route(owner, view, command, request).await
    }

    /// Revalidates membership and identity when using a peer's advertised address or key.
    fn member(&self, view: ClusterViewId, node: Uuid) -> mantissa_registry::Result<PeerValue> {
        let peer = self.active_member(view, node)?;
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(&peer.signing_pub).map_err(io::Error::other)?;
        crate::node::identity::verify_peer_identity(
            &key,
            &node,
            &peer.noise_static_pub,
            &peer.identity_sig,
        )
        .map_err(io::Error::other)?;

        Ok(peer)
    }

    /// Reads a member's current readiness in this view for local admission checks.
    fn active_member(
        &self,
        view: ClusterViewId,
        node: Uuid,
    ) -> mantissa_registry::Result<PeerValue> {
        self.require_view(view)?;
        if !self.state.view.includes_node(&node) {
            return Err(Error::Unavailable);
        }

        let register = self
            .state
            .peers
            .get_reg(&UuidKey::from(node))
            .map_err(io::Error::other)?;
        let peer = register
            .as_ref()
            .and_then(PeerValue::select_reg)
            .ok_or(Error::Unavailable)?;
        if !peer.is_active() {
            return Err(Error::Unavailable);
        }

        Ok(peer)
    }

    /// Keeps a rejoining image holder from serving its catalog before full sync.
    fn require_registry_ready(&self, view: ClusterViewId) -> mantissa_registry::Result<()> {
        if self.state.catalog.recovery_pending() {
            return Err(Error::Unavailable);
        }
        let holder = self.active_member(view, self.state.node)?;
        if !holder.readiness.is_ready() {
            return Err(Error::MemberSyncing(self.state.node));
        }

        Ok(())
    }

    /// Reads the active catalog once this member has finished syncing its registry.
    pub(super) fn list_images(
        &self,
        repository: &str,
        after: &str,
    ) -> anyhow::Result<crate::store::replicated::registry_catalog::ImageListPage> {
        let view = self.state.view.active_view();
        self.require_registry_ready(view)?;
        let page = self.state.catalog.list_images(view, repository, after)?;
        self.require_view(view)?;

        Ok(page)
    }

    /// Rejects a request that crossed a split or merge while a transfer was running.
    fn require_view(&self, view: ClusterViewId) -> mantissa_registry::Result<()> {
        if self.state.view.active_view() != view {
            return Err(Error::Unavailable);
        }

        Ok(())
    }

    /// Checks the original grant on the holder, including source authorization for mounts.
    fn verify_grant(
        &self,
        view: ClusterViewId,
        repository: &str,
        operation: &Operation,
        method: &Method,
        grant: Uuid,
    ) -> mantissa_registry::Result<()> {
        let record = self
            .state
            .catalog
            .grant(&view.to_string(), grant)?
            .ok_or(Error::Unavailable)?;
        for (name, action) in operation.permissions(repository, method) {
            if !record.authorizes(name, action) {
                return Err(Error::Denied);
            }
        }

        Ok(())
    }

    /// Serves a scoped request against the local index with the standard OCI response rules.
    async fn local(&self, mut request: Request) -> Response {
        // Each router matches the local storage path independently of the public listener.
        request.extensions_mut().clear();
        self.local_request(request).await
    }

    /// Runs the image holder's local OCI router after its caller has rebuilt any request scope.
    async fn local_request(&self, request: Request) -> Response {
        match self.state.local.clone().oneshot(request).await {
            Ok(response) => response,
            Err(never) => match never {},
        }
    }

    /// Serializes publication and holder expansion for the same repository.
    fn writer(&self, repository: &str) -> &Mutex<()> {
        let hash = blake3::hash(repository.as_bytes());
        &self.state.writers[usize::from(hash.as_bytes()[0]) % REPOSITORY_LOCKS]
    }
}

/// Builds an internal request that shares URI validation with the main OCI listener.
fn request(method: Method, path: &str, body: Body) -> mantissa_registry::Result<Request> {
    Ok(Request::builder()
        .method(method)
        .uri(path)
        .body(body)
        .map_err(io::Error::other)?)
}

/// Translates catalog conflicts or unavailable rows into retryable registry operations.
fn catalog_error(error: crate::store::replicated::registry_catalog::CatalogError) -> Error {
    use crate::store::replicated::registry_catalog::CatalogError;
    match error {
        CatalogError::ImmutableTag | CatalogError::TagConflict => Error::ImmutableTag,
        CatalogError::Retired => Error::Retiring,
        CatalogError::Registry(error) => error,
        error => {
            tracing::debug!(%error, "registry catalog could not route request");
            Error::Unavailable
        }
    }
}
