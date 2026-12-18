use super::RuntimeBuilder;
use crate::agents::AgentRegistry;
use crate::config;
use crate::gossip::Message;
use crate::ingress::registry::IngressPoolRegistry;
use crate::network::map_capacity::MapCapacityPlan;
use crate::network::registry::NetworkRegistry;
use crate::registry::Registry;
use crate::runtime::oci::DockerRuntimeBackend;
use crate::runtime::set::RuntimeSet;
use crate::runtime::testing::{
    IN_MEMORY_RUNTIME_BACKEND_KIND, new_in_memory_runtime_backend,
    use_in_memory_runtime_backend_from_env,
};
use crate::scheduler::Scheduler;
use crate::scheduler::digest::{
    SchedulerDigestPublisher, SchedulerDigestRegistry, SchedulerDigestReplicator,
};
use crate::secrets::master_key::replication::SecretMasterKeyPublisher;
use crate::server::bootstrap::{
    BootstrapResult, RuntimeRegistries, replicated_volumes::ReplicatedVolumeState,
    runtime::RuntimeReplication, stores::BootstrapStores,
};
use crate::services::{ServiceReconcileTrigger, ServiceRegistry};
use crate::store::local::runtime::{record_runtime_publication, runtime_backend_known};
use crate::store::replicated::registry::{ReplicatedStoreHandles, replicated_store_registry};
use crate::sync::{SyncRunner, SyncStores};
use crate::topology::{Keys, Topology, TopologyConfig, TopologyDependencies, TopologyStorage};
use crate::volumes::replicated::ReplicatedVolumeSupport;
use crate::workload::WorkloadRegistry;
use async_channel::Receiver;
use std::rc::Rc;
use std::sync::Arc;
use tokio::sync::Notify;
use tracing::info;

/// Recovered cluster state and shared registries needed by later subsystem constructors.
pub(super) struct ClusterComponents {
    pub topology: Topology,
    pub scheduler: Rc<Scheduler>,
    pub map_capacity: MapCapacityPlan,
    pub registries: RuntimeRegistries,
    pub replication: RuntimeReplication,
    pub master_keys: MasterKeyComponents,
    pub network_sync: NetworkSyncNotifications,
    pub service_reconcile_trigger: ServiceReconcileTrigger,
    pub runtime_set: RuntimeSet,
    pub images: Arc<crate::images::ImageService>,
}

/// Master-key publication and the notification shared with replication and reconciliation.
pub(super) struct MasterKeyComponents {
    pub publisher: SecretMasterKeyPublisher,
    pub notify: Arc<Notify>,
}

/// Sync wakes network reconciliation when repaired attachment or demand records change.
pub(super) struct NetworkSyncNotifications {
    pub attachments: Arc<Notify>,
    pub demand: Arc<Notify>,
}

impl RuntimeBuilder<'_> {
    /// Restores sync indexes and topology before later controllers inspect the active view.
    ///
    /// Topology needs the master-key publisher during recovery, before secret reconciliation runs.
    pub(super) async fn build_cluster(
        &self,
        volumes: &ReplicatedVolumeState,
        topology_receiver: Receiver<Message>,
    ) -> BootstrapResult<ClusterComponents> {
        let root_schema = self
            .stores
            .restore_root_schema_state(&self.ctx.db, self.options.root_schema_override)?;
        let replicated_volume_support = match volumes.runtime.as_ref() {
            Some(storage) => storage.support(root_schema.publication_generation())?,
            None => ReplicatedVolumeSupport::stopped(
                root_schema.publication_generation(),
                root_schema.info().updated_at_unix_ms,
            ),
        };

        let runtime_health = self.options.runtime_health;
        let health_monitor = mantissa_health::HealthMonitor::new(self.ctx.self_id);
        let secret_master_key_replication_notify = Arc::new(Notify::new());
        let secret_master_key_publisher = SecretMasterKeyPublisher::new(
            self.stores.secret_master_keys.clone(),
            self.gossip_sender.clone(),
            secret_master_key_replication_notify.clone(),
            self.ctx.self_id,
            self.ctx.noise_keys.clone(),
        );
        let topology_stores =
            build_topology_stores(self.stores, secret_master_key_publisher.clone());

        let catalog = crate::store::replicated::registry_catalog::RegistryCatalog::new(
            &self.ctx.db,
            volumes.cluster_view.clone(),
            self.ctx.self_id,
            config::global_config().registry_storage,
        )?;
        catalog.remember_restore_peers(&self.stores.peers)?;
        if let Some(content) = &self.ctx.registry_store {
            catalog.import_grants(content).await?;
        }

        let sync_stores = build_sync_stores(self.stores, catalog);
        sync_stores
            .rebuild_msts_for_root_schema_version(root_schema.supported_version())
            .await
            .map_err(|error| std::io::Error::other(format!("rebuild sync MSTs: {error}")))?;

        let attachment_sync_notify = Arc::new(Notify::new());
        let network_demand_sync_notify = Arc::new(Notify::new());
        let sync_runner = SyncRunner::new(
            sync_stores.clone(),
            root_schema,
            Some(attachment_sync_notify.clone()),
            Some(network_demand_sync_notify.clone()),
            Some(secret_master_key_replication_notify.clone()),
        );
        let sync_gc_progress = sync_runner.gc_progress();

        let network_registry = NetworkRegistry::new(
            self.stores.networks.clone(),
            self.stores.network_peers.clone(),
            self.stores.network_attachments.clone(),
            self.stores.network_addresses.clone(),
            self.ctx.db.clone(),
        )?;
        let agents = AgentRegistry::new(self.stores.agents.clone(), self.ctx.self_id);
        let workload_registry = WorkloadRegistry::new(self.stores.workloads.clone());
        let service_registry = ServiceRegistry::new(self.stores.services.clone());
        let service_reconcile_trigger = ServiceReconcileTrigger::new();
        let ingress_pool_registry = IngressPoolRegistry::new(self.stores.ingress_pools.clone());

        let registry = Registry::new(
            self.stores.peers.clone(),
            self.stores.local_sessions.clone(),
            self.ctx.signing_key.clone(),
            self.ctx.noise_keys.clone(),
            self.ctx.self_id,
            health_monitor.clone(),
            volumes.cluster_view.clone(),
        );

        let images = self.build_image_service();
        images.set_guest_approval_catalog(sync_stores.catalog().clone());
        let runtime_set = self
            .build_runtime_set(images.clone(), volumes.runtime.clone())
            .await?;

        let map_capacity = MapCapacityPlan::for_network(&config::global_config().network)
            .map_err(|error| std::io::Error::other(format!("size eBPF maps: {error:#}")))?;
        let (scheduler, runtime_set) = self
            .build_scheduler(
                registry.clone(),
                map_capacity,
                runtime_set,
                images.microvm_config(),
            )
            .await?;

        let mut runtime_support = runtime_set.advertised_support();
        runtime_support.generation = record_runtime_publication(&self.ctx.db, &runtime_support)?;

        let topology = Topology::new(TopologyConfig {
            addr: self.ctx.listen_addr.clone(),
            gossip_receiver: topology_receiver,
            gossip_sender: self.gossip_sender.clone(),
            node: self.ctx.node.clone(),
            cluster_view: volumes.cluster_view.clone(),
            root_schema,
            stores: topology_stores,
            crypto: Keys {
                noise_public_key: self.ctx.noise_keys.public,
                signing_key: self.ctx.signing_key.clone(),
            },
            deps: TopologyDependencies {
                registry: registry.clone(),
                network_registry: network_registry.clone(),
                agent_registry: agents.clone(),
                workload_registry,
                service_registry: service_registry.clone(),
                service_reconcile_trigger: service_reconcile_trigger.clone(),
                volume_registry: volumes.registry.clone(),
                replicated_volume_split_validator: volumes.split_validator.clone(),
                scheduler: scheduler.clone(),
                sync: sync_runner,
                health_monitor,
                runtime_health,
            },
            runtime_support,
            replicated_volume_support,
        })?;

        restore_topology_derived_state(&topology).await?;

        Ok(ClusterComponents {
            topology,
            scheduler,
            map_capacity,
            registries: RuntimeRegistries {
                peers: registry,
                agents,
                services: service_registry,
                networks: network_registry,
                ingress_pools: ingress_pool_registry,
                volumes: volumes.registry.clone(),
            },
            replication: RuntimeReplication {
                stores: sync_stores,
                gc_progress: sync_gc_progress,
                cluster_view: volumes.cluster_view.clone(),
                root_schema,
            },
            master_keys: MasterKeyComponents {
                publisher: secret_master_key_publisher,
                notify: secret_master_key_replication_notify,
            },
            network_sync: NetworkSyncNotifications {
                attachments: attachment_sync_notify,
                demand: network_demand_sync_notify,
            },
            service_reconcile_trigger,
            runtime_set,
            images,
        })
    }

    /// Attaches digest replication and queues initial capacity before workload admission.
    pub(super) async fn prepare_scheduler_digest_replication(
        &self,
        scheduler: &Scheduler,
        receiver: Receiver<Message>,
    ) -> SchedulerDigestReplicator {
        let registry = SchedulerDigestRegistry::new(self.stores.scheduler_digests.clone());
        let publisher = SchedulerDigestPublisher::new(
            registry.clone(),
            self.gossip_sender.clone(),
            self.ctx.self_id,
        );
        let replicator = SchedulerDigestReplicator::new(registry.clone(), receiver);
        scheduler.set_digest_publisher(publisher);
        scheduler.set_digest_registry(registry);

        scheduler.publish_current_digest().await;

        replicator
    }

    /// Set up scheduler slots for the runtimes found on this node. If existing
    /// workloads leave too little room to prepare VM disks, keep Firecracker
    /// available for recovery and decline new VMs until the next restart.
    async fn build_scheduler(
        &self,
        registry: Registry,
        map_capacity: MapCapacityPlan,
        mut runtimes: RuntimeSet,
        worker: &config::MicrovmRuntimeConfig,
    ) -> BootstrapResult<(Rc<Scheduler>, RuntimeSet)> {
        let scheduler = Rc::new(Scheduler::new(
            self.stores.scheduler_store.clone(),
            registry,
            self.ctx.self_id,
        )?);
        let config = config::global_config().scheduler;
        let map_bytes = map_capacity.reserved_bytes();
        let mut budget = config.for_node(map_bytes, None);

        if runtimes.is_backend_enabled("firecracker") {
            let candidate = config.for_node(map_bytes, Some(worker));
            if scheduler.can_reserve_preparation(&self.ctx.node, candidate) {
                budget = candidate;
            } else {
                let reason = "insufficient capacity for Firecracker image preparation";
                tracing::warn!(target: "task", "{reason}");
                runtimes = runtimes.with_disabled("firecracker", reason.into())?;
            }
        }

        scheduler.set_runtime_set(runtimes.clone());
        scheduler
            .initialize_with_node(&self.ctx.node, budget)
            .await?;

        Ok((scheduler, runtimes))
    }

    /// Discover local runtimes before telling peers which workloads this node can run.
    /// Tests can supply their own runtimes to avoid probing the host.
    async fn build_runtime_set(
        &self,
        images: Arc<crate::images::ImageService>,
        volumes: Option<Arc<crate::volumes::replicated::ReplicatedVolumeRuntime>>,
    ) -> BootstrapResult<RuntimeSet> {
        if let Some(runtime_set) = &self.options.runtime_set {
            return Ok(runtime_set.clone());
        }

        if use_in_memory_runtime_backend_from_env() {
            info!(
                target: "task",
                "using in-memory container runtime from env override"
            );
            return Ok(RuntimeSet::singleton(
                IN_MEMORY_RUNTIME_BACKEND_KIND,
                new_in_memory_runtime_backend(),
            ));
        }

        let configuration = config::RuntimeRegistryConfig {
            microvm: images.microvm_config().clone(),
            ..config::global_config().runtimes
        };
        configuration.validate()?;

        // Only a previously advertised backend can own instances from an earlier start.
        let known_docker = runtime_backend_known(&self.ctx.db, "docker")?;
        let known_firecracker = runtime_backend_known(&self.ctx.db, "firecracker")?;
        let mut unavailable = Vec::new();
        let mut registrations: Vec<(
            &str,
            Arc<dyn crate::runtime::types::RuntimeBackend + Send + Sync>,
        )> = Vec::new();

        if configuration.oci.enabled || known_docker {
            match DockerRuntimeBackend::register().await {
                Ok(docker) => registrations.push(("docker", Arc::new(docker))),
                Err(error) => unavailable.push(("docker", known_docker, error.to_string())),
            }
        }

        if configuration.microvm.enabled || known_firecracker {
            #[cfg(target_os = "linux")]
            match crate::runtime::microvm::firecracker::FirecrackerRuntimeBackend::register(
                configuration.microvm.clone(),
                self.ctx.self_id,
                self.stores.runtime_instances.clone(),
                images.clone(),
                volumes,
                known_firecracker,
            )
            .await
            {
                Ok(backend) => registrations.push(("firecracker", Arc::new(backend))),
                Err(error) => {
                    unavailable.push(("firecracker", known_firecracker, error.to_string()))
                }
            }

            #[cfg(not(target_os = "linux"))]
            unavailable.push((
                "firecracker",
                known_firecracker,
                "Firecracker requires Linux".into(),
            ));
        }

        let mut runtimes = RuntimeSet::new(registrations)?;
        for (kind, known, reason) in unavailable {
            // A missing runtime can block slot release only if it ran here before.
            // Otherwise it cannot own any of this node's slots.
            if !known {
                tracing::debug!(target: "task", backend = kind, "skipping runtime: {reason}");
                continue;
            }

            tracing::warn!(target: "task", backend = kind, "runtime unavailable: {reason}");
            runtimes = runtimes.with_unavailable(kind, reason)?;
        }

        if known_docker && !configuration.oci.enabled {
            runtimes =
                runtimes.with_disabled("docker", "Docker disabled by configuration".into())?;
        }

        if known_firecracker && !configuration.microvm.enabled {
            runtimes = runtimes.with_disabled(
                "firecracker",
                "Firecracker disabled by configuration".into(),
            )?;
        }

        runtimes.refresh_health().await;

        Ok(runtimes)
    }

    /// Shares one image cache between backend recovery and later workload launches.
    fn build_image_service(&self) -> Arc<crate::images::ImageService> {
        if let Some(images) = &self.options.images {
            return images.clone();
        }

        #[cfg(feature = "testkit")]
        if use_in_memory_runtime_backend_from_env() {
            return crate::images::ImageService::test_images();
        }

        let configuration = config::global_config();

        Arc::new(crate::images::ImageService::new(
            configuration.images,
            configuration.runtimes.microvm,
            Some(self.ctx.db.clone()),
        ))
    }
}

/// Shares the durable identity and secret stores used during topology recovery.
fn build_topology_stores(
    stores: &BootstrapStores,
    secret_master_key_publisher: SecretMasterKeyPublisher,
) -> TopologyStorage {
    TopologyStorage {
        local_credential_store: stores.local_creds.clone(),
        local_sessions: stores.local_sessions.clone(),
        session_auth: stores.session_auth.clone(),
        peers: stores.peers.clone(),
        cluster_operations: stores.cluster_operations.clone(),
        cluster_view_store: stores.cluster_view.clone(),
        token_store: stores.token_store.clone(),
        secret_master_store: stores.secret_master_store.clone(),
        secret_keyring: stores.secret_keyring.clone(),
        secrets: stores.secrets.clone(),
        secret_master_keys: stores.secret_master_keys.clone(),
        secret_master_key_publisher,
    }
}

/// Gives sync every replicated domain so recovery and RPC reads use the same stores.
fn build_sync_stores(
    stores: &BootstrapStores,
    catalog: crate::store::replicated::registry_catalog::RegistryCatalog,
) -> SyncStores {
    replicated_store_registry(
        ReplicatedStoreHandles {
            peers: stores.peers.clone(),
            workloads: stores.workloads.clone(),
            services: stores.services.clone(),
            jobs: stores.jobs.clone(),
            agents: stores.agents.clone(),
            secrets: stores.secrets.clone(),
            secret_master_keys: stores.secret_master_keys.clone(),
            networks: stores.networks.clone(),
            network_peers: stores.network_peers.clone(),
            network_attachments: stores.network_attachments.clone(),
            network_addresses: stores.network_addresses.clone(),
            cluster_views: stores.cluster_view.cluster_view_domain_store(),
            cluster_operations: stores.cluster_operations.domain_store(),
            volumes: stores.volumes.clone(),
            volume_nodes: stores.volume_nodes.clone(),
            volume_plans: stores.volume_plans.clone(),
            volume_group_statuses: stores.volume_group_statuses.clone(),
            volume_capacity_requests: stores.volume_capacity_requests.clone(),
            scheduler_digests: stores.scheduler_digests.clone(),
            ingress_pools: stores.ingress_pools.clone(),
        },
        catalog,
    )
}

/// Replays durable cluster operations before controllers act on the recovered cluster view.
async fn restore_topology_derived_state(topology: &Topology) -> BootstrapResult<()> {
    let completed_retirements = topology.publish_pending_view_retirements().await?;
    if completed_retirements > 0 {
        info!(
            target: "cluster_view",
            completed_retirements,
            "completed pending source cluster view retirements during startup"
        );
    }

    match topology.restore_cluster_names_from_operations().await {
        Ok(restored) if restored > 0 => {
            info!(
                target: "cluster_view",
                restored,
                "restored cluster lineage names from durable operation history"
            );
        }
        Ok(_) => {}
        Err(error) => {
            tracing::warn!(
                target: "cluster_view",
                "failed to restore cluster lineage names from operation history: {error}"
            );
        }
    }

    let replayed = topology.replay_cluster_operations_on_startup().await?;
    if replayed > 0 {
        info!(
            target: "cluster_view",
            replayed,
            "replayed pending cluster operations during startup"
        );
    }

    topology
        .reconcile_finalized_cluster_transitions_for_active_view(
            "startup finalized-row reconciliation",
        )
        .await?;

    if let Err(error) = topology.publish_local_cluster_node_count().await {
        tracing::warn!(
            target: "cluster_view",
            "failed to publish local cluster node count during startup recovery: {error}"
        );
    }

    Ok(())
}
