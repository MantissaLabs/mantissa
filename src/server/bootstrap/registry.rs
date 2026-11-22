use std::io;

use mantissa_registry::{BoundRegistry, RegistryAuth};
use mantissa_store::uuid_key::UuidKey;
use uuid::Uuid;

use super::BootedRuntime;
use crate::cluster::ClusterViewState;
use crate::server::RunHandles;
use crate::store::replicated::peers::PeersStore;
use crate::topology::peers::PeerValue;

/// Binds HTTPS before advertising the daemon as ready and owns it with the other transports.
pub(super) async fn start_daemon_transports(
    runtime: &BootedRuntime,
    enable_unix_socket: bool,
) -> io::Result<RunHandles> {
    let config = crate::config::global_config().registry;
    let Some(config) = config else {
        return runtime.server.start_nonblocking(enable_unix_socket).await;
    };
    let store = runtime
        .server
        .registry_store()
        .ok_or_else(|| {
            io::Error::other("the daemon has no content store for the registry listener")
        })?
        .clone();

    let listener = BoundRegistry::bind(config, &store).await?;
    let cluster = runtime
        .server
        .registry_cluster
        .as_ref()
        .ok_or_else(|| io::Error::other("registry cluster service is unavailable"))?;
    cluster
        .set_docker_registry_address(listener.origin())
        .map_err(io::Error::other)?;
    let handler = cluster.handler();
    let issuer = runtime.server.identity.id;
    let signing_key = &runtime.server.identity.signing_key;
    let local_key = signing_key.verifying_key().to_bytes();
    let view = runtime.components.replication.cluster_view.clone();
    let issuer_view = view.clone();
    let peers = runtime.stores.peers.clone();

    let auth = RegistryAuth::new(
        cluster.clone(),
        listener.origin().into(),
        issuer,
        signing_key,
        move || view.active_view().to_string(),
        move |id| {
            if id == issuer {
                return Some(local_key);
            }

            member_key(&peers, &issuer_view, id)
        },
    )?;

    let mut handles = runtime.server.start_nonblocking(enable_unix_socket).await?;
    tracing::info!(origin = listener.origin(), "OCI registry listening");
    if let Some(path) = listener.ca_certificate() {
        tracing::info!(ca = %path.display(), "local OCI registry CA");
    }
    handles.registry_task = Some(tokio::spawn(async move {
        if let Err(error) = listener.serve_cluster(store, auth, handler).await {
            tracing::error!(%error, "OCI registry listener stopped");
        }
    }));

    Ok(handles)
}

/// Keeps a stopped issuer verifiable while it remains a trusted member of the current view.
fn member_key(peers: &PeersStore, view: &ClusterViewState, id: Uuid) -> Option<[u8; 32]> {
    if !view.includes_node(&id) {
        return None;
    }

    let register = peers.get_reg(&UuidKey::from(id)).ok()??;
    let peer = PeerValue::select_reg(&register)?;
    if !peer.is_active() {
        return None;
    }

    let key = ed25519_dalek::VerifyingKey::from_bytes(&peer.signing_pub).ok()?;
    crate::node::identity::verify_peer_identity(
        &key,
        &id,
        &peer.noise_static_pub,
        &peer.identity_sig,
    )
    .ok()?;

    Some(peer.signing_pub)
}
