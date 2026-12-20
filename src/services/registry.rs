use crate::cluster::ClusterViewId;
use crate::services::ordering::compare_service_specs;
use crate::services::types::{ServiceEvent, ServiceSpecValue, compute_service_id};
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::store::replicated::services::ServiceStore;
use anyhow::{Result, anyhow};
use mantissa_store::uuid_key::UuidKey;
use std::collections::HashSet;
use uuid::Uuid;

#[derive(Clone)]
pub struct ServiceRegistry {
    store: ServiceStore,
}

impl ServiceRegistry {
    pub fn new(store: ServiceStore) -> Self {
        Self { store }
    }

    /// Returns the underlying store change clock so callers can invalidate cached projections.
    pub fn change_clock(&self) -> u64 {
        self.store.change_clock()
    }

    /// Replaces the service row while retaining the generation history used for task cleanup.
    pub async fn upsert(&self, value: ServiceSpecValue) -> Result<()> {
        self.update_in_view(value.id, None, |_| Some(value))
            .await
            .map_err(|e| anyhow!("service upsert failed: {e}"))?;
        Ok(())
    }

    /// Updates the service row only while its original cluster view permits the write.
    pub(super) async fn update_in_view(
        &self,
        id: Uuid,
        view: Option<ClusterViewId>,
        update: impl FnOnce(Option<ServiceSpecValue>) -> Option<ServiceSpecValue>,
    ) -> mantissa_store::Result<bool> {
        self.store
            .update_value_checked(
                &UuidKey::from(id),
                |snapshot| {
                    let current =
                        snapshot.and_then(|snapshot| select_best_service_spec(snapshot.as_slice()));
                    let latest_epoch = current
                        .as_ref()
                        .map_or(0, ServiceSpecValue::latest_known_epoch);

                    // The write replaces the register's observed versions with a single row.
                    // Keep the epochs that workers may still have tasks for.
                    let mut next = update(current)?;
                    next.record_superseded_epoch(latest_epoch);
                    Some(next)
                },
                |tx| {
                    view.map_or(Ok(()), |view| {
                        ClusterViewStore::require_write_view(tx, view)
                    })
                },
            )
            .await
    }

    /// Returns the committed register so a relayed stop retains its original vector clock.
    pub(super) fn gossip_event(&self, id: Uuid) -> Result<Option<ServiceEvent>> {
        let Some(bytes) = self.store.get_register_bytes(&id.into())? else {
            return Ok(None);
        };
        Ok(Some(ServiceEvent::from_stored_register(id, &bytes)?))
    }

    /// Merges a peer's register under the same view and causal rules as anti-entropy.
    pub(super) async fn merge_event(
        &self,
        view: ClusterViewId,
        event: &ServiceEvent,
    ) -> Result<bool> {
        let register = mantissa_store::codec::read_mvreg_row::<ServiceSpecValue, Uuid>(
            event.register.get_root_as_reader()?,
        )?;
        anyhow::ensure!(
            !register.entries().is_empty()
                && register
                    .entries()
                    .iter()
                    .all(|entry| entry.value().id == event.service_id && !entry.clock().is_empty()),
            "invalid register for service {}",
            event.service_id
        );

        let result = self
            .store
            .apply_delta_chunk_checked(
                vec![(event.service_id.into(), register)],
                Vec::new(),
                |tx| ClusterViewStore::require_write_view(tx, view),
            )
            .await;
        match result {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    #[allow(dead_code)]
    pub async fn remove_by_id(&self, id: Uuid) -> Result<()> {
        self.store
            .remove(&UuidKey::from(id))
            .await
            .map_err(|e| anyhow!("service remove failed: {e}"))?;
        Ok(())
    }

    pub fn get(&self, id: Uuid) -> Result<Option<ServiceSpecValue>> {
        let key = UuidKey::from(id);
        let snapshot = self
            .store
            .get_snapshot(&key)
            .map_err(|e| anyhow!("service lookup failed: {e}"))?;

        Ok(snapshot.and_then(|snap| select_best_service_spec(snap.as_slice())))
    }

    /// Returns one service by its exact deterministic service name.
    ///
    /// Service identifiers are derived from service names, so exact-name lookup can use the
    /// same keyed store path as UUID lookup. The name check guards the selector contract if a
    /// future service-id scheme changes or an unexpected hash collision is ever observed.
    pub fn get_by_name(&self, service_name: &str) -> Result<Option<ServiceSpecValue>> {
        let id = compute_service_id(service_name);
        Ok(self
            .get(id)?
            .filter(|service| service.service_name == service_name))
    }

    pub fn list(&self) -> Result<Vec<ServiceSpecValue>> {
        let (entries, _) = self
            .store
            .load_all()
            .map_err(|e| anyhow!("service store load_all failed: {e}"))?;

        let mut seen = HashSet::new();
        let mut values = Vec::with_capacity(entries.len());
        for (key, snapshot) in entries {
            let id = key.to_uuid();
            if let Some(value) = select_best_service_spec(snapshot.as_slice())
                && seen.insert(id)
            {
                values.push(value);
            }
        }

        values.sort_by(|a, b| a.service_name.cmp(&b.service_name));

        Ok(values)
    }

    #[allow(dead_code)]
    pub fn compute_id(&self, service_name: &str) -> Uuid {
        compute_service_id(service_name)
    }
}

/// Selects the winning manifest while retaining the epochs of concurrent deployments.
/// A worker may already be running tasks from any of those deployments when the rows merge.
fn select_best_service_spec(values: &[ServiceSpecValue]) -> Option<ServiceSpecValue> {
    if let [value] = values {
        return Some(value.clone());
    }

    // Resolve each generation before comparing it with the next. Otherwise a delayed
    // bootstrap could revive a generation whose running row has already lost to a stop.
    let mut ordered: Vec<_> = values.iter().collect();
    ordered.sort_by_key(|value| value.service_epoch);
    let mut winner = None;
    let mut latest_epoch = 0;
    for generation in ordered.chunk_by(|left, right| left.service_epoch == right.service_epoch) {
        let candidate = generation
            .iter()
            .copied()
            .max_by(|a, b| compare_service_specs(a, b))?;

        // A rollback can retire a deployment's progress. An operator can still have
        // stopped that deployment on a peer that had yet to see the rollback.
        if winner.is_none_or(|current| {
            (candidate.status.is_stop() || candidate.service_epoch > latest_epoch)
                && compare_service_specs(candidate, current).is_gt()
        }) {
            winner = Some(candidate);
        }

        for value in generation {
            latest_epoch = latest_epoch.max(value.latest_known_epoch());
        }
    }

    let mut resolved = winner?.clone();
    resolved.record_superseded_epoch(latest_epoch);
    Some(resolved)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::types::TaskTemplateSpecValue;
    use crate::services::types::{
        ServicePreviousGeneration, ServiceRolloutPhase, ServiceRolloutState, ServiceStatus,
    };
    use crate::store::replicated::services::open_service_store;
    use crate::workload::types::ExecutionSpec;
    use chrono::{DateTime, Duration as ChronoDuration, Utc};
    use mantissa_store::database::Database;
    use std::cmp::Ordering;
    use tempfile::tempdir;

    fn temp_store() -> ServiceStore {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("services.redb");
        let db = std::sync::Arc::new(Database::create(path).expect("create db"));
        open_service_store(db.clone(), Uuid::new_v4()).expect("open service store")
    }

    #[tokio::test]
    async fn upsert_and_list_services() {
        let store = temp_store();
        let registry = ServiceRegistry::new(store);

        let manifest_id = Uuid::new_v4();
        let spec = ServiceSpecValue::new(
            manifest_id,
            "demo-manifest",
            "demo-service",
            vec![TaskTemplateSpecValue {
                name: "web".into(),
                execution_platform: Default::default(),
                isolation_mode: Default::default(),
                isolation_profile: None,
                execution: ExecutionSpec {
                    resolved_execution: None,
                    sandbox_policy: None,
                    image: "ghcr.io/demo/web:latest".into(),
                    command: vec!["--port".into(), "8080".into()],
                    tty: false,
                    cpu_millis: 0,
                    memory_bytes: 0,
                    gpu: Default::default(),
                    restart_policy: None,
                    termination_grace_period_secs: None,
                    pre_stop_command: None,
                    liveness: None,
                    env: Vec::new(),
                    registry_auth: None,
                    secret_files: Vec::new(),
                    volumes: Vec::new(),
                    networks: Vec::new(),
                    ports: Vec::new(),
                    placement: Default::default(),
                },
                depends_on: Vec::new(),
                replicas: 2,
                readiness: None,
                public_port: None,
                public_protocol: None,
                public_source_cidrs: Vec::new(),
                public_ingress: Default::default(),
                placement_preferences: Vec::new(),
                autoscale: None,
            }],
            vec![Uuid::new_v4()],
        );

        registry.upsert(spec.clone()).await.expect("upsert");

        let fetched = registry.get(spec.id).expect("get").expect("value");
        assert_eq!(fetched.task_templates.len(), 1);
        assert_eq!(fetched.task_templates[0].image, "ghcr.io/demo/web:latest");

        let fetched_by_name = registry
            .get_by_name("demo-service")
            .expect("get by name")
            .expect("value by name");
        assert_eq!(fetched_by_name.id, spec.id);
        assert_eq!(
            fetched_by_name.task_templates[0].image,
            "ghcr.io/demo/web:latest"
        );
        assert!(
            registry
                .get_by_name("missing-service")
                .expect("get missing by name")
                .is_none(),
            "missing service names should return no row"
        );

        let listed = registry.list().expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].service_name, "demo-service");
        assert_eq!(listed[0].task_templates.len(), 1);
        assert_eq!(listed[0].task_templates[0].name, "web");

        // Update same service with new manifest id (should overwrite)
        let mut updated = ServiceSpecValue::new(
            Uuid::new_v4(),
            "demo-manifest",
            "demo-service",
            vec![TaskTemplateSpecValue {
                name: "web".into(),
                execution_platform: Default::default(),
                isolation_mode: Default::default(),
                isolation_profile: None,
                execution: ExecutionSpec {
                    resolved_execution: None,
                    sandbox_policy: None,
                    image: "ghcr.io/demo/web:v2".into(),
                    command: vec![],
                    tty: false,
                    cpu_millis: 0,
                    memory_bytes: 0,
                    gpu: Default::default(),
                    restart_policy: None,
                    termination_grace_period_secs: None,
                    pre_stop_command: None,
                    liveness: None,
                    env: Vec::new(),
                    registry_auth: None,
                    secret_files: Vec::new(),
                    volumes: Vec::new(),
                    networks: Vec::new(),
                    ports: Vec::new(),
                    placement: Default::default(),
                },
                depends_on: Vec::new(),
                replicas: 3,
                readiness: None,
                public_port: None,
                public_protocol: None,
                public_source_cidrs: Vec::new(),
                public_ingress: Default::default(),
                placement_preferences: Vec::new(),
                autoscale: None,
            }],
            vec![Uuid::new_v4(), Uuid::new_v4()],
        );
        updated.service_epoch = spec.service_epoch.saturating_add(1);
        registry.upsert(updated.clone()).await.expect("upsert");

        let listed = registry.list().expect("list again");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].task_templates[0].image, "ghcr.io/demo/web:v2");
        assert_eq!(listed[0].task_templates[0].replicas, 3);
    }

    /// Builds a service value with explicit lifecycle metadata for preference tests.
    fn build_service_value(
        manifest_id: Uuid,
        status: ServiceStatus,
        updated_at: DateTime<Utc>,
        replica_ids: Vec<Uuid>,
    ) -> ServiceSpecValue {
        let task_templates = vec![TaskTemplateSpecValue {
            name: "api".into(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: ExecutionSpec {
                resolved_execution: None,
                sandbox_policy: None,
                image: "ghcr.io/demo/api:latest".into(),
                command: Vec::new(),
                tty: false,
                cpu_millis: 0,
                memory_bytes: 0,
                gpu: Default::default(),
                restart_policy: None,
                termination_grace_period_secs: None,
                pre_stop_command: None,
                liveness: None,
                env: Vec::new(),
                registry_auth: None,
                secret_files: Vec::new(),
                volumes: Vec::new(),
                networks: Vec::new(),
                ports: Vec::new(),
                placement: Default::default(),
            },
            depends_on: Vec::new(),
            replicas: 1,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
            placement_preferences: Vec::new(),
            autoscale: None,
        }];

        let mut value =
            ServiceSpecValue::new(manifest_id, "manifest", "svc", task_templates, replica_ids);
        value.status = status;
        value.updated_at = updated_at.to_rfc3339();
        value
    }

    /// Ensures stopped services do not prefer stale cross-manifest running candidates.
    #[test]
    fn stopped_rejects_manifest_mismatch_running_candidate() {
        let now = Utc::now();
        let mut current =
            build_service_value(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
        current.service_epoch = 2;
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            now + ChronoDuration::seconds(3),
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 3;

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// A concurrent deployment of another manifest must also honor the stop.
    #[test]
    fn stopped_beats_a_concurrent_bootstrap_from_another_manifest() {
        let now = Utc::now();
        let mut current =
            build_service_value(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
        current.service_epoch = 4;
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Deploying,
            now + ChronoDuration::seconds(3),
            Vec::new(),
        );
        candidate.service_epoch = 5;

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures stopped services reject manifest-mismatch Deploying candidates with task ids.
    #[test]
    fn stopped_rejects_manifest_mismatch_deploying_prefilled_candidate() {
        let now = Utc::now();
        let mut current =
            build_service_value(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
        current.service_epoch = 6;
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Deploying,
            now + ChronoDuration::seconds(3),
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 7;

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures plain prior-generation running values do not override a fresh deploying intent.
    #[test]
    fn deploying_rejects_previous_generation_running_without_rollout_history() {
        let now = Utc::now();
        let mut current = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Deploying,
            now + ChronoDuration::seconds(3),
            Vec::new(),
        );
        current.service_epoch = 12;
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            now + ChronoDuration::seconds(4),
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 11;

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures stale prior-generation failed values cannot block a fresh deploy bootstrap.
    #[test]
    fn deploying_rejects_previous_generation_failed_rollout_history_when_stale() {
        let now = Utc::now();
        let mut current = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Deploying,
            now + ChronoDuration::seconds(3),
            Vec::new(),
        );
        current.service_epoch = 22;

        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Failed,
            now,
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 21;
        candidate.rollout = ServiceRolloutState {
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 1,
            last_error: Some("older failed generation".into()),
            ..ServiceRolloutState::default()
        };

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures rollback history alone cannot block an ordinary fresh deploying generation.
    #[test]
    fn deploying_rejects_previous_generation_rollback_history_without_active_rollback() {
        let now = Utc::now();
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            now + ChronoDuration::seconds(4),
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 31;
        candidate.rollout = ServiceRolloutState {
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 1,
            last_error: Some("previous redeploy failed".into()),
            ..ServiceRolloutState::default()
        };

        let mut current =
            build_service_value(Uuid::new_v4(), ServiceStatus::Deploying, now, Vec::new());
        current.service_epoch = 32;
        current.previous_generation = Some(ServicePreviousGeneration::from_service(&candidate));

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures a retrying rollout does not accept stale rollback history before rollback starts.
    #[test]
    fn rolling_forward_rejects_previous_generation_rollback_history() {
        let now = Utc::now();
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            now + ChronoDuration::seconds(4),
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 41;
        candidate.rollout = ServiceRolloutState {
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 1,
            last_error: Some("previous redeploy failed".into()),
            ..ServiceRolloutState::default()
        };

        let mut current =
            build_service_value(Uuid::new_v4(), ServiceStatus::Deploying, now, Vec::new());
        current.service_epoch = 42;
        current.previous_generation = Some(ServicePreviousGeneration::from_service(&candidate));
        current.rollout = ServiceRolloutState {
            phase: ServiceRolloutPhase::RollingForward,
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 2,
            last_error: Some("retryable rollout failure".into()),
        };

        assert_eq!(compare_service_specs(&candidate, &current), Ordering::Less);
    }

    /// Ensures explicit rollback completions beat the immediately newer deploying generation.
    #[test]
    fn deploying_prefers_previous_generation_running_rollback_candidate() {
        let now = Utc::now();
        let mut candidate = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            now,
            vec![Uuid::new_v4()],
        );
        candidate.service_epoch = 11;
        candidate.rollout = ServiceRolloutState {
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 1,
            last_error: Some("redeploy failed".into()),
            ..ServiceRolloutState::default()
        };

        let mut current = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Deploying,
            now + ChronoDuration::seconds(3),
            Vec::new(),
        );
        current.service_epoch = 12;
        current.previous_generation = Some(ServicePreviousGeneration::from_service(&candidate));
        current.rollout = ServiceRolloutState {
            phase: ServiceRolloutPhase::RollingBack,
            total_steps: 1,
            completed_steps: 0,
            failed_steps: 1,
            max_failures: 1,
            last_error: Some("redeploy failed".into()),
        };

        assert_eq!(
            compare_service_specs(&candidate, &current),
            Ordering::Greater
        );
    }

    /// All inactive states retain a cancelled restart after the register is written again.
    #[tokio::test]
    async fn inactive_services_remember_superseded_generations() {
        use ServiceStatus::{Failed, Running, Stopped, Stopping};

        let now = Utc::now();
        for status in [Stopping, Stopped, Failed] {
            let registry = ServiceRegistry::new(temp_store());
            let inactive = build_service_value(Uuid::new_v4(), status, now, Vec::new());
            let mut restart = build_service_value(Uuid::new_v4(), Running, now, Vec::new());
            restart.start_new_generation();

            let resolved = select_best_service_spec(&[inactive.clone(), restart.clone()]).unwrap();
            assert_eq!(resolved.status(), status);
            assert!(resolved.supersedes_epoch(restart.service_epoch));

            registry
                .upsert(resolved)
                .await
                .expect("save the resolved stop or failure");
            registry
                .upsert(inactive.clone())
                .await
                .expect("save an update from the original generation");
            let mut saved = registry.get(inactive.id).unwrap().unwrap();
            let mut delayed = restart.clone();
            delayed.set_status(ServiceStatus::Deploying);
            assert!(
                compare_service_specs(&saved, &delayed).is_gt(),
                "{status:?} should still reject the delayed bootstrap"
            );

            saved.start_new_generation();
            assert_eq!(
                saved.service_epoch, 2,
                "recovery from {status:?} needs fresh task IDs"
            );
        }
    }

    /// Two concurrent versions and their original clocks must survive the gossip wire format.
    #[tokio::test]
    async fn service_gossip_transfers_the_complete_stored_register() {
        use crate::services::service::{read_service_event, write_service_event};
        use mantissa_protocol::services::service_event;
        use mantissa_store::mvreg::MvReg;

        let sender = ServiceRegistry::new(temp_store());
        let receiver = ServiceRegistry::new(temp_store());
        let running = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Running,
            Utc::now(),
            Vec::new(),
        );
        let id = running.id;
        let mut stopped = running.clone();
        stopped.set_status(ServiceStatus::Stopped);

        let mut register = MvReg::new();
        let mut concurrent_stop = MvReg::new();
        register.write(Uuid::new_v4(), running);
        concurrent_stop.write(Uuid::new_v4(), stopped);
        register.merge(concurrent_stop);
        sender
            .store
            .merge_register(&id.into(), &register)
            .await
            .expect("save both versions");

        let outgoing = sender
            .gossip_event(id)
            .unwrap()
            .expect("stored service register");
        let incoming = {
            let mut message = capnp::message::Builder::new_default();
            write_service_event(message.init_root(), &outgoing).expect("write service gossip");
            let wire = message
                .get_root_as_reader::<service_event::Reader>()
                .unwrap();
            assert_eq!(wire.get_register().unwrap().get_entries().unwrap().len(), 2);
            read_service_event(wire).expect("read both versions from gossip")
        };
        receiver
            .merge_event(ClusterViewId::legacy_default(), &incoming)
            .await
            .unwrap();

        let received = receiver
            .store
            .get_reg(&id.into())
            .unwrap()
            .expect("received register");
        assert_eq!(
            received, register,
            "each value must retain its original clock"
        );
    }

    /// Replaying a stopped register through a third node must preserve the order of the
    /// original writes. A restart that observed that stop should still win on every node.
    #[tokio::test]
    async fn relayed_stop_cannot_cancel_a_restart_that_observed_it() {
        let origin = ServiceRegistry::new(temp_store());
        let peer = ServiceRegistry::new(temp_store());
        let relay = ServiceRegistry::new(temp_store());
        let view = ClusterViewId::legacy_default();
        let mut service = build_service_value(
            Uuid::new_v4(),
            ServiceStatus::Stopped,
            Utc::now(),
            Vec::new(),
        );
        origin.upsert(service.clone()).await.unwrap();
        let stop = origin.gossip_event(service.id).unwrap().unwrap();
        peer.merge_event(view, &stop).await.unwrap();

        service.start_new_generation();
        service.set_status(ServiceStatus::Running);
        peer.upsert(service.clone()).await.unwrap();
        let restart = peer.gossip_event(service.id).unwrap().unwrap();

        relay.merge_event(view, &stop).await.unwrap();
        let relayed_stop = relay.gossip_event(service.id).unwrap().unwrap();
        for recipient in [&origin, &peer, &relay] {
            recipient.merge_event(view, &restart).await.unwrap();
            recipient.merge_event(view, &relayed_stop).await.unwrap();
            assert_eq!(
                recipient.get(service.id).unwrap().unwrap(),
                service,
                "a delayed copy of the original stop should leave the restarted service running"
            );
        }
    }

    /// An operator stop takes precedence over every concurrent phase, even when both
    /// deployments used the same manifest or one version already retired the other's epoch.
    #[test]
    fn concurrent_stop_wins_across_service_phases_and_generations() {
        use ServiceStatus::{Deploying, Failed, Running, Stopped, Stopping, VolumeUnavailable};

        for stop_status in [Stopping, Stopped] {
            let mut stop = build_service_value(Uuid::new_v4(), stop_status, Utc::now(), Vec::new());
            stop.service_epoch = 1;
            for phase in [Deploying, Running, VolumeUnavailable, Failed] {
                for epoch in [0, 1, 2] {
                    let mut progress = stop.clone();
                    progress.service_epoch = epoch;
                    progress.record_superseded_epoch(2);
                    progress.set_status(phase);

                    for versions in [[stop.clone(), progress.clone()], [progress, stop.clone()]] {
                        let winner = select_best_service_spec(&versions).unwrap();
                        assert_eq!(
                            winner.status(),
                            stop_status,
                            "concurrent {phase:?} at epoch {epoch} must honor {stop_status:?}"
                        );
                        assert_eq!(
                            winner.latest_known_epoch(),
                            2,
                            "cleanup must cover both deployments"
                        );
                    }
                }
            }
        }
    }

    /// A stop that wins over a rollback also covers the deployment that rollback discarded.
    #[test]
    fn merged_stop_preserves_retired_epochs_across_three_versions() {
        let now = Utc::now();
        let stop = build_service_value(Uuid::new_v4(), ServiceStatus::Stopped, now, Vec::new());
        let mut rollback =
            build_service_value(Uuid::new_v4(), ServiceStatus::Running, now, Vec::new());
        rollback.service_epoch = 1;
        rollback.record_superseded_epoch(2);
        let mut delayed =
            build_service_value(Uuid::new_v4(), ServiceStatus::Deploying, now, Vec::new());
        delayed.service_epoch = 2;

        for values in [
            [stop.clone(), rollback.clone(), delayed.clone()],
            [delayed.clone(), stop.clone(), rollback.clone()],
            [rollback, delayed, stop.clone()],
        ] {
            let resolved = select_best_service_spec(&values).unwrap();
            assert_eq!(resolved.manifest_id, stop.manifest_id);
            assert!(
                resolved.supersedes_epoch(2),
                "the retired bootstrap must stay retired"
            );
        }
    }
}
