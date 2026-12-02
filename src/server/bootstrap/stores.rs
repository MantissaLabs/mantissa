use super::{BootstrapContext, BootstrapResult, runtime::BootstrapOptions};
use crate::cluster::{
    ClusterViewId, ClusterViewState, MIN_SUPPORTED_ROOT_SCHEMA_VERSION, RootSchemaState,
    SUPPORTED_ROOT_SCHEMA_VERSION,
};
use crate::rest::RestTokenStore;
use crate::secrets::crypto::SecretKeyring;
use crate::secrets::master_key::envelope::PassphraseProvider;
use crate::server::auth::AuthStore;
use crate::store::local::{
    LocalCredentialStore, LocalSessionStore, SecretMasterStore,
    next_root_schema_publication_generation,
};
use crate::store::replicated::agents::{AgentStore, open_agent_store};
use crate::store::replicated::cluster_operations::ClusterOperationStore;
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::store::replicated::ingress::{IngressPoolStore, open_ingress_pool_store};
use crate::store::replicated::jobs::{JobStore, open_job_store};
use crate::store::replicated::networks::{
    NetworkAddressStore, NetworkAttachmentStore, NetworkPeerStore, NetworkSpecStore,
    open_network_address_store, open_network_attachment_store, open_network_peer_store,
    open_network_spec_store,
};
use crate::store::replicated::peers::{PeersStore, open_peers_store};
use crate::store::replicated::scheduler::{SchedulerStore, open_scheduler_store};
use crate::store::replicated::scheduler_digests::{
    SchedulerDigestStore, open_scheduler_digest_store,
};
use crate::store::replicated::secret_key_sync::{
    SecretMasterKeyStore, open_secret_master_key_store,
};
use crate::store::replicated::secrets::{SecretStore, open_secret_store};
use crate::store::replicated::services::{ServiceStore, open_service_store};
use crate::store::replicated::volumes::{
    ReplicatedVolumeCapacityRequestStore, ReplicatedVolumeGroupStatusStore,
    ReplicatedVolumePlanStore, VolumeNodeStore, VolumeSpecStore,
    open_replicated_volume_capacity_request_store, open_replicated_volume_group_status_store,
    open_replicated_volume_plan_store, open_volume_node_store, open_volume_spec_store,
};
use crate::store::replicated::workloads::{WorkloadStore, open_workload_store};
use crate::token::TokenStore;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::info;

/// Wraps one bootstrap store error with a short startup-specific context.
///
/// This keeps storage open failures readable without introducing a custom error
/// enum for each individual store creation step.
fn store_error(context: &str, error: impl std::fmt::Display) -> Box<dyn std::error::Error> {
    Box::new(std::io::Error::other(format!("{context}: {error}")))
}

/// Durable stores opened during bootstrap.
///
/// This groups the persistent state needed by topology, scheduling, secrets,
/// services, networks, and volumes before the runtime actors are assembled.
pub struct BootstrapStores {
    pub runtime_instances: crate::store::local::runtime::RuntimeInstanceStore,
    pub peers: PeersStore,
    pub cluster_operations: ClusterOperationStore,
    pub cluster_view: ClusterViewStore,
    pub session_auth: AuthStore,
    pub local_sessions: LocalSessionStore,
    pub local_creds: LocalCredentialStore,
    pub token_store: TokenStore,
    pub rest_token_store: RestTokenStore,
    pub secret_master_store: SecretMasterStore,
    pub workloads: WorkloadStore,
    pub jobs: JobStore,
    pub agents: AgentStore,
    pub scheduler_store: SchedulerStore,
    pub scheduler_digests: SchedulerDigestStore,
    pub services: ServiceStore,
    pub secrets: SecretStore,
    pub secret_master_keys: SecretMasterKeyStore,
    pub networks: NetworkSpecStore,
    pub network_addresses: NetworkAddressStore,
    pub network_peers: NetworkPeerStore,
    pub network_attachments: NetworkAttachmentStore,
    pub volumes: VolumeSpecStore,
    pub volume_nodes: VolumeNodeStore,
    pub volume_plans: ReplicatedVolumePlanStore,
    pub volume_group_statuses: ReplicatedVolumeGroupStatusStore,
    pub volume_capacity_requests: ReplicatedVolumeCapacityRequestStore,
    pub ingress_pools: IngressPoolStore,
    pub secret_keyring: Arc<RwLock<SecretKeyring>>,
}

impl BootstrapStores {
    /// Opens the durable stores and warms their on-disk indexes.
    ///
    /// This isolates storage concerns from runtime assembly so later bootstrap
    /// phases can work with a fully prepared persistent state view.
    pub(super) async fn open(
        ctx: &BootstrapContext,
        options: &BootstrapOptions,
    ) -> BootstrapResult<Self> {
        let peers = open_peers_store(ctx.db.clone(), ctx.self_id)?;
        peers.rebuild_mst_from_disk().await?;

        let cluster_operations = ClusterOperationStore::new(ctx.db.clone(), ctx.self_id)?;
        cluster_operations.rebuild_mst_from_disk().await?;
        let cluster_view = ClusterViewStore::new(ctx.db.clone(), ctx.self_id)?;
        cluster_view.rebuild_cluster_view_domain_mst().await?;

        let session_ticket_ttl_secs = crate::config::session_ticket_ttl_secs();
        let session_auth = AuthStore::with_ticket_ttl(ctx.db.clone(), session_ticket_ttl_secs)?;
        let local_sessions = LocalSessionStore::open_with_ticket_ttl(
            ctx.db.clone(),
            &ctx.noise_keys,
            session_ticket_ttl_secs,
        )?;
        let local_creds = LocalCredentialStore::new(ctx.db.clone())?;

        let token_store = TokenStore::load(ctx.db.clone())
            .map_err(|error| store_error("load persistent join token", error))?;
        let rest_token_store = RestTokenStore::load(ctx.db.clone(), options.rest_token_enabled)
            .map_err(|error| store_error("load persistent REST token", error))?;

        let passphrase = options.master_key_passphrase.clone().ok_or_else(|| {
            store_error(
                "open secret master key store",
                "master key passphrase source is required",
            )
        })?;
        let secret_master_envelope_provider = Arc::new(PassphraseProvider::with_params(
            passphrase,
            options.master_key_kdf_params,
        ));
        let secret_master_store =
            SecretMasterStore::new(ctx.db.clone(), secret_master_envelope_provider)
                .map_err(|error| store_error("open secret master key store", error))?;
        let master_record = secret_master_store
            .ensure_current_for_node(ClusterViewId::legacy_default(), ctx.self_id)
            .map_err(|error| store_error("ensure current secret master record", error))?;
        let secret_keyring = Arc::new(RwLock::new(SecretKeyring::new(
            secret_master_store.clone(),
            master_record,
        )));

        peers.debug_dump_root("peers").await;

        let workloads = open_workload_store(ctx.db.clone(), ctx.self_id)?;
        workloads.rebuild_mst_from_disk().await?;

        let jobs = open_job_store(ctx.db.clone(), ctx.self_id)?;
        jobs.rebuild_mst_from_disk().await?;

        let agents = open_agent_store(ctx.db.clone(), ctx.self_id)?;
        agents.rebuild_mst_from_disk().await?;

        let scheduler_store = open_scheduler_store(ctx.db.clone(), ctx.self_id)?;
        scheduler_store.rebuild_mst_from_disk().await?;

        let scheduler_digests = open_scheduler_digest_store(ctx.db.clone(), ctx.self_id)?;
        scheduler_digests.rebuild_mst_from_disk().await?;

        let services = open_service_store(ctx.db.clone(), ctx.self_id)?;
        services.rebuild_mst_from_disk().await?;

        let secrets = open_secret_store(ctx.db.clone(), ctx.self_id)?;
        secrets.rebuild_mst_from_disk().await?;

        let secret_master_keys = open_secret_master_key_store(ctx.db.clone(), ctx.self_id)?;
        secret_master_keys.rebuild_mst_from_disk().await?;

        let networks = open_network_spec_store(ctx.db.clone(), ctx.self_id)?;
        networks.rebuild_mst_from_disk().await?;

        let network_addresses = open_network_address_store(ctx.db.clone(), ctx.self_id)?;
        network_addresses.rebuild_mst_from_disk().await?;

        let network_peers = open_network_peer_store(ctx.db.clone(), ctx.self_id)?;
        network_peers.rebuild_mst_from_disk().await?;

        let network_attachments = open_network_attachment_store(ctx.db.clone(), ctx.self_id)?;
        network_attachments.rebuild_mst_from_disk().await?;

        let volumes = open_volume_spec_store(ctx.db.clone(), ctx.self_id)?;
        volumes.rebuild_mst_from_disk().await?;

        let volume_nodes = open_volume_node_store(ctx.db.clone(), ctx.self_id)?;
        volume_nodes.rebuild_mst_from_disk().await?;

        let volume_plans = open_replicated_volume_plan_store(ctx.db.clone(), ctx.self_id)?;
        volume_plans.rebuild_mst_from_disk().await?;

        let volume_group_statuses =
            open_replicated_volume_group_status_store(ctx.db.clone(), ctx.self_id)?;
        volume_group_statuses.rebuild_mst_from_disk().await?;

        let volume_capacity_requests =
            open_replicated_volume_capacity_request_store(ctx.db.clone(), ctx.self_id)?;
        volume_capacity_requests.rebuild_mst_from_disk().await?;

        let ingress_pools = open_ingress_pool_store(ctx.db.clone(), ctx.self_id)?;
        ingress_pools.rebuild_mst_from_disk().await?;

        Ok(Self {
            runtime_instances: crate::store::local::runtime::RuntimeInstanceStore::new(
                ctx.db.clone(),
            )?,
            peers,
            cluster_operations,
            cluster_view,
            session_auth,
            local_sessions,
            local_creds,
            token_store,
            rest_token_store,
            secret_master_store,
            workloads,
            jobs,
            agents,
            scheduler_store,
            scheduler_digests,
            services,
            secrets,
            secret_master_keys,
            networks,
            network_peers,
            network_addresses,
            network_attachments,
            volumes,
            volume_nodes,
            volume_plans,
            volume_group_statuses,
            volume_capacity_requests,
            ingress_pools,
            secret_keyring,
        })
    }

    /// Restores the last committed cluster view and its sibling-view nodes.
    ///
    /// The runtime uses this to rebuild cluster-scoped services before any
    /// network traffic is accepted.
    pub(super) fn restore_cluster_view_state(&self) -> BootstrapResult<ClusterViewState> {
        let persisted = self
            .cluster_view
            .read_persisted_cluster_view()
            .map_err(|error| store_error("read persisted cluster view", error))?;
        let active_view = persisted
            .active_view
            .unwrap_or_else(ClusterViewId::legacy_default);
        if persisted.active_view.is_some() {
            info!(
                target: "cluster_view",
                active_view = %active_view,
                "restored persisted active cluster view during startup"
            );
        }
        Ok(ClusterViewState::with_out_of_view_nodes(
            active_view,
            persisted.out_of_view_node_ids,
        ))
    }

    /// Builds the local semantic root schema support range advertised at startup.
    pub(super) fn restore_root_schema_state(
        &self,
        db: &mantissa_store::database::Database,
        override_state: Option<RootSchemaState>,
    ) -> BootstrapResult<RootSchemaState> {
        let publication_generation = next_root_schema_publication_generation(db)
            .map_err(|error| store_error("advance root schema publication generation", error))?;

        if let Some(root_schema) = override_state {
            let root_schema = RootSchemaState::with_publication_generation(
                root_schema.minimum_supported_version(),
                root_schema.supported_version(),
                publication_generation,
            )
            .map_err(|error| store_error("build overridden root schema state", error))?;
            info!(
                target: "sync",
                minimum_root_schema_version = root_schema.minimum_supported_version(),
                supported_root_schema_version = root_schema.supported_version(),
                root_schema_publication_generation = root_schema.publication_generation(),
                "initialized overridden local root schema support range during startup"
            );
            return Ok(root_schema);
        }

        info!(
            target: "sync",
            minimum_root_schema_version = MIN_SUPPORTED_ROOT_SCHEMA_VERSION,
            supported_root_schema_version = SUPPORTED_ROOT_SCHEMA_VERSION,
            root_schema_publication_generation = publication_generation,
            "initialized local root schema support range during startup"
        );

        RootSchemaState::with_publication_generation(
            MIN_SUPPORTED_ROOT_SCHEMA_VERSION,
            SUPPORTED_ROOT_SCHEMA_VERSION,
            publication_generation,
        )
        .map_err(|error| store_error("build root schema state", error))
    }
}
