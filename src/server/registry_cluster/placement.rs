use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::response::Response;
use http::{HeaderMap, Method, StatusCode};
use mantissa_health::Status as HealthStatus;
use mantissa_registry::{Error, ManifestReference, Operation, registry_error};
use uuid::Uuid;

use super::transport::{PeerOperation, ReadAccess, ReplicaPlacement};
use super::{RegistryCluster, catalog_error, request};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::{
    PublicationState, RepositoryPlacement, StorageCandidate,
};
use crate::topology::peers::PeerValue;

const LOOKUP_PEERS: usize = 8;

pub(super) enum Lookup {
    Found(RepositoryPlacement),
    Absent,
    Uncertain,
}

impl RegistryCluster {
    /// Reads an agreed placement or blocks routing until competing records are reconciled.
    pub(super) fn local_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> mantissa_registry::Result<Option<RepositoryPlacement>> {
        let placements = self
            .state
            .catalog
            .placements(view, repository)
            .map_err(catalog_error)?;
        if placements.len() > 1 {
            return Err(Error::Unavailable);
        }

        Ok(placements.into_iter().next())
    }

    /// Reads locally known metadata and asks peers only after a catalog miss.
    pub(super) async fn find_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> mantissa_registry::Result<Lookup> {
        if let Some(placement) = self.local_placement(view, repository)? {
            return Ok(Lookup::Found(placement));
        }

        self.lookup_peers(view, repository).await
    }

    /// Probes a bounded set of peers for metadata while preserving uncertain misses.
    async fn lookup_peers(
        &self,
        view: ClusterViewId,
        repository: &str,
    ) -> mantissa_registry::Result<Lookup> {
        let mut peers = self.active_peers(view)?;
        peers.retain(|(node, _)| *node != self.state.node);
        let mut uncertain = peers.len() > LOOKUP_PEERS;
        let mut selected: Option<RepositoryPlacement> = None;
        for (node, _) in peers.into_iter().take(LOOKUP_PEERS) {
            let operation = PeerOperation::Lookup {
                repository: repository.to_owned(),
            };
            let message = request(Method::GET, "/", Body::empty())?;
            let Ok(Ok(result)) = tokio::time::timeout(Duration::from_secs(2), async {
                let response = self.route(node, view, operation, message).await?;
                if !response.status().is_success() {
                    return Err(Error::Unavailable);
                }

                let bytes = to_bytes(response.into_body(), 4096)
                    .await
                    .map_err(std::io::Error::other)?;
                Ok::<Option<RepositoryPlacement>, Error>(serde_json::from_slice(&bytes)?)
            })
            .await
            else {
                uncertain = true;
                continue;
            };
            let Some(placement) = result else {
                continue;
            };
            self.state
                .catalog
                .check_placement(&placement)
                .map_err(catalog_error)?;
            if let Some(previous) = &selected {
                if previous.revision > placement.revision {
                    continue;
                }
                if placement.revision > previous.revision {
                    selected = Some(placement);
                    continue;
                }
                if previous.required_replicas != placement.required_replicas
                    || previous.owner != placement.owner
                {
                    return Err(Error::Unavailable);
                }
                if placement.holders.is_subset(&previous.holders) {
                    continue;
                }
                if !previous.holders.is_subset(&placement.holders) {
                    return Err(Error::Unavailable);
                }
            }

            selected = Some(placement);
        }

        match selected {
            Some(placement) => Ok(Lookup::Found(placement)),
            None if uncertain => Ok(Lookup::Uncertain),
            None => Ok(Lookup::Absent),
        }
    }

    /// Combines registry capacity reports with active peers and failure domains.
    pub(super) fn candidates(
        &self,
        view: ClusterViewId,
    ) -> mantissa_registry::Result<Vec<StorageCandidate>> {
        let capacity = self
            .state
            .catalog
            .storage_capacity(view)
            .map_err(catalog_error)?;
        let health = self.state.health.snapshot();
        let mut candidates = Vec::new();
        for (node, peer) in self.active_peers(view)? {
            let Some(available_bytes) = capacity.get(&node).copied() else {
                continue;
            };
            if !peer.readiness.is_ready() || peer.scheduling.drain_requested {
                continue;
            }
            if matches!(health.get(&node), Some(HealthStatus::Down)) || available_bytes == 0 {
                continue;
            }
            let failure_domain = peer
                .labels
                .labels
                .iter()
                .find(|label| label.key == "registry.failure-domain")
                .map(|label| label.value.clone());

            candidates.push(StorageCandidate {
                node,
                available_bytes,
                failure_domain,
            });
        }

        Ok(candidates)
    }

    /// Reads current peer membership for a fresh placement or a catalog miss.
    pub(super) fn active_peers(
        &self,
        view: ClusterViewId,
    ) -> mantissa_registry::Result<Vec<(Uuid, PeerValue)>> {
        self.require_view(view)?;
        let (rows, _) = self
            .state
            .peers
            .load_all_regs()
            .map_err(std::io::Error::other)?;
        let mut peers = Vec::new();
        for (key, register) in rows {
            let node = key.to_uuid();
            if !self.state.view.includes_node(&node) {
                continue;
            }
            if let Some(peer) = PeerValue::select_reg(&register).filter(PeerValue::is_active) {
                peers.push((node, peer));
            }
        }

        Ok(peers)
    }

    /// Gives a new repository as many eligible holders as bootstrap currently allows.
    pub(super) async fn allocate(
        &self,
        view: ClusterViewId,
        repository: &str,
        needed_bytes: u64,
    ) -> mantissa_registry::Result<RepositoryPlacement> {
        let candidates = self.candidates(view)?;
        let target = self.state.catalog.replica_target();
        let required = self.write_count(view, target, candidates.len()).await?;
        let placement = self
            .state
            .catalog
            .choose_holders(repository, target, required, needed_bytes, &candidates)
            .map_err(catalog_error)?;
        self.state
            .catalog
            .install_placement(view, repository, placement.clone())
            .await
            .map_err(catalog_error)?;

        Ok(placement)
    }

    /// Permanently closes bootstrap for this target after enough storage members are ready.
    async fn write_count(
        &self,
        view: ClusterViewId,
        target: u16,
        eligible: usize,
    ) -> mantissa_registry::Result<u16> {
        if eligible >= usize::from(target) {
            self.state
                .catalog
                .require_full_replication(view, target)
                .await
                .map_err(catalog_error)?;
            return Ok(target);
        }
        if self
            .state
            .catalog
            .requires_full_replication(view, target)
            .map_err(catalog_error)?
        {
            return Ok(target);
        }

        u16::try_from(eligible).map_err(|_| Error::Unavailable)
    }

    /// Extends the owner-held placement as nodes join while retaining all prior holders.
    pub(super) async fn expand_placement(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> mantissa_registry::Result<RepositoryPlacement> {
        if placement.owner != self.state.node {
            return Err(Error::Unavailable);
        }
        self.require_writable(view, repository, placement)?;
        if placement.holders.len() == usize::from(placement.required_replicas) {
            return Ok(placement.clone());
        }

        let candidates = self.candidates(view)?;
        let required = self
            .write_count(view, placement.required_replicas, candidates.len())
            .await?;
        let extra = usize::from(required).saturating_sub(placement.holders.len());
        if extra == 0 {
            return Ok(placement.clone());
        }

        let existing = &placement.holders;
        let spares: Vec<_> = candidates
            .into_iter()
            .filter(|entry| !existing.contains(&entry.node))
            .collect();
        let extra = u16::try_from(extra).map_err(|_| Error::Unavailable)?;
        let added = self
            .state
            .catalog
            .choose_holders(repository, extra, extra, 1, &spares)
            .map_err(catalog_error)?;
        let mut expanded = placement.clone();
        expanded.holders.extend(&added.holders);
        let replica = ReplicaPlacement::Current(expanded.clone());
        for holder in &added.holders {
            self.copy_repository(view, repository, &replica, *holder)
                .await?;
        }

        self.install_on_holders(view, repository, &expanded).await?;
        self.state
            .catalog
            .install_placement(view, repository, expanded.clone())
            .await
            .map_err(catalog_error)?;

        Ok(expanded)
    }

    /// Records the planned holder set at replicas once their bootstrap content is complete.
    pub(super) async fn install_on_holders(
        &self,
        view: ClusterViewId,
        repository: &str,
        placement: &RepositoryPlacement,
    ) -> mantissa_registry::Result<()> {
        for holder in self.other_holders(placement) {
            let install = PeerOperation::Install {
                repository: repository.to_owned(),
                placement: placement.clone(),
            };
            let response = self
                .route(
                    holder,
                    view,
                    install,
                    request(Method::PUT, "/", Body::empty())?,
                )
                .await?;
            if !response.status().is_success() {
                return Err(Error::Unavailable);
            }
        }

        Ok(())
    }

    /// Persists the bootstrap decision at the holders before their first full write.
    pub(super) async fn enforce_full_on_holders(
        &self,
        view: ClusterViewId,
        placement: &RepositoryPlacement,
    ) -> mantissa_registry::Result<()> {
        if placement.holders.len() < usize::from(placement.required_replicas) {
            return Ok(());
        }

        self.state
            .catalog
            .require_full_replication(view, placement.required_replicas)
            .await
            .map_err(catalog_error)?;
        for holder in self.other_holders(placement) {
            let operation = PeerOperation::Durability {
                replicas: placement.required_replicas,
            };
            let response = self
                .route(
                    holder,
                    view,
                    operation,
                    request(Method::PUT, "/", Body::empty())?,
                )
                .await?;
            if !response.status().is_success() {
                return Err(Error::Unavailable);
            }
        }

        Ok(())
    }

    /// Revisits local repositories as holders leave, return, or finish syncing.
    pub(in crate::server) async fn complete_bootstrap(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(2));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            let view = self.state.view.active_view();
            if let Err(error) = self.bootstrap_pass(view).await {
                tracing::debug!(%error, "registry bootstrap will retry");
            }
        }
    }

    /// Repairs each local placement before replacing missing holders or adding copies.
    /// A conflict in one repository must leave the others free to recover.
    async fn bootstrap_pass(&self, view: ClusterViewId) -> mantissa_registry::Result<()> {
        if self.state.catalog.recovery_pending() {
            return Ok(());
        }
        self.state
            .catalog
            .release_finished_transitions(view, &self.state.operations)
            .await
            .map_err(catalog_error)?;
        let _mutation = self.registry_mutation(view)?;
        let target = self.state.catalog.replica_target();
        if !self
            .state
            .catalog
            .requires_full_replication(view, target)
            .map_err(catalog_error)?
        {
            let available = self.candidates(view)?.len();
            self.write_count(view, target, available).await?;
        }

        let catalog = &self.state.catalog;
        let repositories = catalog
            .repositories_for_holder(view, self.state.node)
            .map_err(catalog_error)?;
        for repository in repositories {
            let placement = match catalog.placement_for_repair(view, &repository).await {
                Ok(Some(placement)) => placement,
                Ok(None) => continue,
                Err(error) => {
                    tracing::debug!(%error, %repository, "registry placement repair will retry");
                    continue;
                }
            };

            match self
                .replace_unavailable_holders(view, &repository, &placement)
                .await
            {
                Ok(true) => continue,
                Ok(false) => {}
                Err(error) => {
                    tracing::debug!(%error, %repository, "registry holder replacement will retry");
                    continue;
                }
            }
            if placement.owner != self.state.node
                || placement.holders.len() == usize::from(placement.required_replicas)
            {
                continue;
            }
            let Ok(_writer) = self.writer(&repository).try_lock() else {
                continue;
            };
            if let Err(error) = self.expand_placement(view, &repository, &placement).await {
                tracing::debug!(%error, %repository, "registry holders are still catching up");
            }
        }

        Ok(())
    }

    /// Tries another holder when a read's first route is unavailable.
    pub(super) async fn read(
        &self,
        view: ClusterViewId,
        repository: &str,
        access: ReadAccess,
        request: Request,
    ) -> mantissa_registry::Result<Response> {
        let placement = match self.find_placement(view, repository).await? {
            Lookup::Found(placement) => placement,
            Lookup::Absent => return Ok(registry_error(Error::RepositoryUnknown)),
            Lookup::Uncertain => return Err(Error::Unavailable),
        };
        let method = request.method().clone();
        if let (&Method::GET, Ok((_, Operation::Blob(digest)))) =
            (&method, Operation::parse(&request))
        {
            let cached = self
                .try_cached_read(
                    view,
                    &placement,
                    access,
                    digest,
                    request.uri(),
                    request.headers(),
                )
                .await;
            if let Some(response) = cached {
                return Ok(response);
            }
        }
        let path = request
            .uri()
            .path_and_query()
            .map_or("/", |value| value.as_str())
            .to_owned();
        let headers = request.headers().clone();
        let response = self
            .fetch_from_holders(view, &placement, access, &method, &path, &headers)
            .await;
        if !matches!(response, Err(Error::Unavailable)) {
            return response;
        }

        let Lookup::Found(refreshed) = self.lookup_peers(view, repository).await? else {
            return response;
        };
        if refreshed == placement {
            return response;
        }

        self.fetch_from_holders(view, &refreshed, access, &method, &path, &headers)
            .await
    }

    /// Forwards only the read headers so retries never reuse a consumed HTTP body.
    pub(super) async fn fetch_from_holders(
        &self,
        view: ClusterViewId,
        placement: &RepositoryPlacement,
        access: ReadAccess,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> mantissa_registry::Result<Response> {
        let mut definitive = None;
        let mut unavailable = false;
        let local = placement.holders.get(&self.state.node);
        let remote = placement
            .holders
            .iter()
            .filter(|node| **node != self.state.node);
        for node in local.into_iter().chain(remote) {
            let mut forwarded = super::request(method.clone(), path, Body::empty())?;
            *forwarded.headers_mut() = headers.clone();
            let operation = PeerOperation::Read {
                placement: placement.clone(),
                access,
            };
            match self.route(*node, view, operation, forwarded).await {
                Ok(response) if response.status().is_success() => return Ok(response),
                Ok(response) if response.status() == StatusCode::NOT_FOUND => {
                    definitive = Some(response)
                }
                Ok(response) if response.status().is_client_error() => return Ok(response),
                Err(Error::Denied) => return Err(Error::Denied),
                _ => unavailable = true,
            }
        }
        if unavailable {
            return Err(Error::Unavailable);
        }

        definitive.ok_or(Error::Unavailable)
    }

    /// Checks read access and confirms this node still holds the repository.
    /// Uses the catalog to hide deleted content and unpublished manifests.
    pub(super) async fn serve_read(
        &self,
        view: ClusterViewId,
        placement: RepositoryPlacement,
        access: ReadAccess,
        mut request: Request,
    ) -> mantissa_registry::Result<Response> {
        let (repository, operation) = Operation::parse(&request)?;
        self.authorize_read(view, &repository, &operation, request.method(), access)?;
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            return Err(Error::Unavailable);
        }
        let Some(current) = self.local_placement(view, &repository)? else {
            return Err(Error::Unavailable);
        };
        if !current.holders.contains(&self.state.node) {
            return Err(Error::Unavailable);
        }
        self.require_registry_ready(view)?;

        if current.revision != placement.revision {
            return Err(Error::Unavailable);
        }
        if current.owner != placement.owner
            || current.required_replicas != placement.required_replicas
        {
            return Err(Error::Unavailable);
        }

        if matches!(operation, Operation::Tags) {
            let catalog = self.state.catalog.clone();
            request.extensions_mut().clear();
            mantissa_registry::filter_tag_list(&mut request, move |tag| {
                let targets = catalog
                    .tag_targets(view, &repository, tag)
                    .map_err(catalog_error)?;
                for digest in targets {
                    if catalog
                        .is_published(view, &repository, digest)
                        .map_err(catalog_error)?
                    {
                        return Ok(true);
                    }
                }

                Ok(false)
            });

            return Ok(self.local_request(request).await);
        }

        if let Operation::Manifest(reference) = &operation {
            let admission = request
                .headers()
                .contains_key(mantissa_registry::IMAGE_ADMISSION_HEADER);
            let authorized = self.check_manifest_read(view, &repository, reference, admission);
            if let Err(error) = authorized {
                return Ok(registry_error(error));
            }
        }
        if let Operation::Blob(digest) = operation
            && self.digest_deleted(view, &repository, digest)?
        {
            return Ok(registry_error(Error::BlobUnknown));
        }
        if let Operation::Referrers(subject) = operation {
            if self.digest_deleted(view, &repository, subject)? {
                return Ok(registry_error(Error::ManifestUnknown));
            }

            let cluster = self.clone();
            request.extensions_mut().clear();
            mantissa_registry::filter_referrer_list(&mut request, move |digest| {
                Ok(!cluster.digest_deleted(view, &repository, digest)?)
            });

            return Ok(self.local_request(request).await);
        }

        #[cfg(feature = "testkit")]
        let full_blob_read =
            matches!(operation, Operation::Blob(_)) && request.method() == Method::GET;
        let response = self.local(request).await;
        #[cfg(feature = "testkit")]
        if full_blob_read && response.status() == StatusCode::OK {
            self.state
                .holder_blob_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        Ok(response)
    }

    /// Serves saved digest references while keeping a retiring manifest out of new workloads.
    fn check_manifest_read(
        &self,
        view: ClusterViewId,
        repository: &str,
        reference: &str,
        admission: bool,
    ) -> mantissa_registry::Result<()> {
        let (digest, tag) = match reference.parse() {
            Ok(digest) => (digest, None),
            Err(_) => {
                let digest = self
                    .state
                    .catalog
                    .tag_digest(view, repository, reference)
                    .map_err(catalog_error)?
                    .ok_or(Error::ManifestUnknown)?;
                (digest, Some(reference))
            }
        };
        let state = self
            .state
            .catalog
            .publication_state(view, repository, digest)
            .map_err(catalog_error)?;
        match state {
            None | Some(PublicationState::Deleted) => return Err(Error::ManifestUnknown),
            Some(PublicationState::Retiring) if admission => return Err(Error::Retiring),
            Some(PublicationState::Retiring) if tag.is_some() => {
                return Err(Error::ManifestUnknown);
            }
            _ => {}
        }

        if let Some(tag) = tag {
            let local = self
                .state
                .store
                .manifest_info(repository, ManifestReference::Tag(tag))?;
            if local.map(|(digest, _, _)| digest) != Some(digest) {
                return Err(Error::Unavailable);
            }
        }

        Ok(())
    }

    /// Returns the remote holders when the owner is coordinating a replicated write.
    pub(super) fn other_holders<'a>(
        &self,
        placement: &'a RepositoryPlacement,
    ) -> impl Iterator<Item = Uuid> + 'a {
        let local = self.state.node;
        placement
            .holders
            .iter()
            .copied()
            .filter(move |node| *node != local)
    }
}
