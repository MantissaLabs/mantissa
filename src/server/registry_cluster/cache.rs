use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use futures::TryStreamExt;
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, Method, StatusCode, Uri};
use mantissa_health::Status as HealthStatus;
use mantissa_registry::{CachedLayer, Digest, Error, Operation, Result, cached_layer_response};
use parking_lot::Mutex;
use tokio::sync::{Mutex as AsyncMutex, Semaphore};
use tokio_util::io::StreamReader;
use uuid::Uuid;

use super::RegistryCluster;
use super::transport::{PeerOperation, ReadAccess};
use crate::cluster::ClusterViewId;
use crate::store::replicated::registry_catalog::RepositoryPlacement;

const CACHE_PEERS: usize = 8;
const MEMBERSHIP_AGE: Duration = Duration::from_secs(5);
const MAX_CACHE_FILES: usize = 4096;
const MAX_CACHE_READERS: usize = 128;

pub(super) struct LayerCache {
    quota: u64,
    state: Mutex<CacheState>,
    peers: Mutex<Option<CacheMembership>>,
    readers: Arc<Semaphore>,
}

#[derive(Default)]
struct CacheState {
    bytes: u64,
    reserved: u64,
    reserved_files: usize,
    entries: HashMap<Digest, CacheEntry>,
    fills: HashMap<Digest, Weak<AsyncMutex<()>>>,
}

struct CacheEntry {
    layer: Arc<CachedLayer>,
    last_used: Instant,
}

struct CacheMembership {
    view: ClusterViewId,
    nodes: Arc<[Uuid]>,
    checked_at: Instant,
}

struct CacheReservation<'a> {
    cache: &'a LayerCache,
    bytes: u64,
}

impl LayerCache {
    /// Keeps read cache bytes separate from the content store's durable membership.
    pub(super) fn new(quota: u64) -> Self {
        Self {
            quota,
            state: Mutex::default(),
            peers: Mutex::default(),
            readers: Arc::new(Semaphore::new(MAX_CACHE_READERS)),
        }
    }

    /// Shares one fill lock for a digest and frees lock entries after the waiting readers leave.
    fn fill_lock(&self, digest: Digest) -> Result<Arc<AsyncMutex<()>>> {
        let mut state = self.state.lock();
        if let Some(current) = state.fills.get(&digest).and_then(Weak::upgrade) {
            return Ok(current);
        }
        if state.fills.len() >= MAX_CACHE_FILES {
            state.fills.retain(|_, lock| lock.strong_count() != 0);
        }
        if state.fills.len() >= MAX_CACHE_FILES {
            return Err(Error::TransferLimit);
        }

        let lock = Arc::new(AsyncMutex::new(()));
        state.fills.insert(digest, Arc::downgrade(&lock));

        Ok(lock)
    }

    /// Pins a verified file before releasing the cache lock so it cannot be evicted mid-response.
    fn get(&self, digest: Digest, size: u64) -> Option<Arc<CachedLayer>> {
        let mut state = self.state.lock();
        let entry = state.entries.get_mut(&digest)?;
        if entry.layer.size != size {
            return None;
        }

        entry.last_used = Instant::now();

        Some(entry.layer.clone())
    }

    /// Makes room before a fill by evicting idle files in least recently used order.
    fn reserve(&self, bytes: u64) -> Result<CacheReservation<'_>> {
        if bytes > self.quota {
            return Err(Error::DiskHeadroom);
        }

        let mut state = self.state.lock();
        loop {
            let used = state.bytes.saturating_add(state.reserved);
            let enough_space = bytes <= self.quota.saturating_sub(used);
            if enough_space && state.entries.len() + state.reserved_files < MAX_CACHE_FILES {
                break;
            }
            let oldest = state
                .entries
                .iter()
                .filter(|(_, entry)| Arc::strong_count(&entry.layer) == 1)
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(digest, _)| *digest);
            let Some(digest) = oldest else {
                return Err(Error::DiskHeadroom);
            };
            let Some(removed) = state.entries.remove(&digest) else {
                return Err(Error::State("idle cache file disappeared"));
            };

            state.bytes -= removed.layer.size;
        }
        state.reserved += bytes;
        state.reserved_files += 1;

        Ok(CacheReservation { cache: self, bytes })
    }
}

impl CacheReservation<'_> {
    /// Makes a verified layer visible once and converts its temporary quota reservation into usage.
    fn install(mut self, digest: Digest, layer: CachedLayer) -> Arc<CachedLayer> {
        let layer = Arc::new(layer);
        let mut state = self.cache.state.lock();
        state.reserved -= self.bytes;
        self.bytes = 0;
        let entry = CacheEntry {
            layer: layer.clone(),
            last_used: Instant::now(),
        };
        if let Some(previous) = state.entries.insert(digest, entry) {
            state.bytes -= previous.layer.size;
        }
        state.bytes += layer.size;

        layer
    }
}

impl Drop for CacheReservation<'_> {
    /// Returns unused capacity if a holder transfer fails or the reader disconnects.
    fn drop(&mut self) {
        let mut state = self.cache.state.lock();
        state.reserved -= self.bytes;
        state.reserved_files -= 1;
    }
}

impl RegistryCluster {
    /// Sends blob reads through one cache peer and lets the normal holder route handle failures.
    pub(super) async fn try_cached_read(
        &self,
        view: ClusterViewId,
        placement: &RepositoryPlacement,
        access: ReadAccess,
        digest: Digest,
        uri: &Uri,
        headers: &HeaderMap,
    ) -> Option<Response> {
        if self.state.cache.quota == 0 || placement.holders.contains(&self.state.node) {
            return None;
        }
        let peers = self.cache_members(view).ok()?;
        let node = select_cache_peer(&peers, placement, self.state.node, digest)?;
        if self.state.health.status(node) == HealthStatus::Down {
            return None;
        }
        let path = uri.path_and_query()?.as_str();
        let mut routed = super::request(Method::GET, path, Body::empty()).ok()?;
        *routed.headers_mut() = headers.clone();

        let operation = PeerOperation::CacheRead {
            placement: placement.clone(),
            access,
        };
        let response = self.route(node, view, operation, routed).await.ok()?;
        if !response.status().is_success() {
            return None;
        }

        Some(response)
    }

    /// Checks at an image holder that the blob still belongs to the repository
    /// before serving it from this node's cache.
    pub(super) async fn serve_cached_read(
        &self,
        view: ClusterViewId,
        placement: RepositoryPlacement,
        access: ReadAccess,
        request: Request,
    ) -> Result<Response> {
        if request.method() != Method::GET || self.state.cache.quota == 0 {
            return Err(Error::Unavailable);
        }
        let (repository, operation) = Operation::parse(&request)?;
        let Operation::Blob(digest) = operation else {
            return Err(Error::Denied);
        };
        self.authorize_read(view, &repository, &operation, request.method(), access)?;

        let permit = self
            .state
            .cache
            .readers
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::TransferLimit)?;
        let path = request.uri().path();
        let headers = HeaderMap::new();
        let membership = self
            .fetch_from_holders(view, &placement, access, &Method::HEAD, path, &headers)
            .await?;
        if membership.status() != StatusCode::OK {
            return Err(Error::Unavailable);
        }
        let size = membership
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|size| size.to_str().ok())
            .and_then(|size| size.parse().ok())
            .ok_or(Error::SizeMismatch)?;

        let layer = self
            .get_or_fill_layer(view, &placement, access, path, digest, size)
            .await?;
        self.require_view(view)?;
        self.authorize_read(view, &repository, &operation, request.method(), access)?;

        let response = cached_layer_response(layer, digest, request.headers(), permit).await;

        Ok(response.map(|body| self.fence_body(view, body)))
    }

    /// Lets one request fetch the full blob while others wait for its verified file.
    async fn get_or_fill_layer(
        &self,
        view: ClusterViewId,
        placement: &RepositoryPlacement,
        access: ReadAccess,
        path: &str,
        digest: Digest,
        size: u64,
    ) -> Result<Arc<CachedLayer>> {
        let cache = &self.state.cache;
        let lock = cache.fill_lock(digest)?;
        let _fill = lock.lock().await;
        if let Some(layer) = cache.get(digest, size) {
            return Ok(layer);
        }

        let space = cache.reserve(size)?;
        let headers = HeaderMap::new();
        let response = self
            .fetch_from_holders(view, placement, access, &Method::GET, path, &headers)
            .await?;
        if response.status() != StatusCode::OK {
            return Err(Error::Unavailable);
        }
        let stream = response
            .into_body()
            .into_data_stream()
            .map_err(io::Error::other);
        let layer = self
            .state
            .store
            .cache_layer(size, digest, StreamReader::new(stream))
            .await?;
        self.require_view(view)?;

        Ok(space.install(digest, layer))
    }

    /// Refreshes the small routing snapshot independently of each request's authorization check.
    fn cache_members(&self, view: ClusterViewId) -> Result<Arc<[Uuid]>> {
        let mut cached = self.state.cache.peers.lock();
        if let Some(membership) = cached.as_ref().filter(|entry| entry.view == view) {
            let fresh = membership.checked_at.elapsed() < MEMBERSHIP_AGE;
            if fresh {
                return Ok(membership.nodes.clone());
            }
        }

        let members: Arc<[Uuid]> = self
            .active_peers(view)?
            .into_iter()
            .filter(|(_, peer)| peer.readiness.is_ready() && !peer.scheduling.drain_requested)
            .map(|(id, _)| id)
            .collect();
        *cached = Some(CacheMembership {
            view,
            nodes: members.clone(),
            checked_at: Instant::now(),
        });

        Ok(members)
    }
}

/// Assigns readers to one of at most eight cache peers for a digest using stable hashes.
fn select_cache_peer(
    members: &[Uuid],
    placement: &RepositoryPlacement,
    reader: Uuid,
    digest: Digest,
) -> Option<Uuid> {
    if members.len() <= CACHE_PEERS {
        return Some(reader);
    }

    let text = digest.to_string();
    let mut hash = blake3::Hasher::new();
    hash.update(text.as_bytes());
    let mut peers: Vec<_> = members
        .iter()
        .filter(|node| !placement.holders.contains(node))
        .map(|node| {
            let mut hash = hash.clone();
            hash.update(node.as_bytes());
            (*hash.finalize().as_bytes(), *node)
        })
        .collect();
    if peers.len() > CACHE_PEERS {
        peers.select_nth_unstable(CACHE_PEERS);
        peers.truncate(CACHE_PEERS);
    }
    if peers.is_empty() {
        return None;
    }

    peers.sort_unstable();
    hash.update(reader.as_bytes());
    let index = usize::from(hash.finalize().as_bytes()[0]) % peers.len();

    Some(peers[index].1)
}
