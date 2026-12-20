use crate::store::replicated::workloads::WorkloadStore;
use crate::workload::model::{WorkloadValue, best_workload_value};
use anyhow::Result;
use mantissa_store::uuid_key::UuidKey;
use uuid::Uuid;

/// Read/write registry over replicated workload rows used by higher-level orchestration paths.
#[derive(Clone)]
pub struct WorkloadRegistry {
    store: WorkloadStore,
}

impl WorkloadRegistry {
    /// Builds the registry from the underlying replicated workload store.
    pub fn new(store: WorkloadStore) -> Self {
        Self { store }
    }

    /// Lists the canonical workload values currently assigned to one node.
    pub fn list_values_on_node(&self, node_id: Uuid) -> Result<Vec<WorkloadValue>> {
        let mut values = Vec::new();
        self.store.for_each_snapshot(|_, snapshot| {
            if let Some(value) = best_workload_value(snapshot.as_slice())
                && value.node_id == node_id
            {
                values.push(value.clone());
            }
        })?;

        Ok(values)
    }

    /// Forget local replicas selected by the split without sending deletions
    /// to the child that still owns them. Services track the missing IDs until merge.
    pub(crate) async fn purge_local_where(
        &self,
        remove: impl Fn(&WorkloadValue) -> bool,
    ) -> Result<Vec<Uuid>> {
        let removed = self
            .store
            .purge_local_where(|snapshot| {
                best_workload_value(snapshot.as_slice()).is_some_and(&remove)
            })
            .await?;

        Ok(removed.into_iter().map(UuidKey::to_uuid).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::replicated::workloads::open_workload_store;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};
    use crate::workload::model::{WorkloadPhase, WorkloadValueDraft};
    use mantissa_store::database::Database;
    use std::sync::Arc;
    use tempfile::tempdir;

    /// Builds one temporary registry so registry behavior can be tested against a real store.
    fn temp_registry() -> WorkloadRegistry {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("workload-registry.redb");
        let db = Arc::new(Database::create(path).expect("create db"));
        let store = open_workload_store(db, Uuid::new_v4()).expect("open workload store");
        WorkloadRegistry::new(store)
    }

    /// Builds one minimal workload row for the provided node and phase.
    fn workload_value(node_id: Uuid, name: &str, state: WorkloadPhase) -> WorkloadValue {
        WorkloadValue::new(WorkloadValueDraft {
            resolved_execution: None,
            sandbox_policy: None,
            execution_assignment: None,
            id: Uuid::new_v4(),
            name: name.to_string(),
            image: "ghcr.io/demo/workload:latest".to_string(),
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: IsolationMode::Standard,
            isolation_profile: None,
            state,
            phase_reason: None,
            phase_progress: None,
            created_at: "2026-04-09T00:00:00Z".to_string(),
            updated_at: "2026-04-09T00:00:00Z".to_string(),
            command: Vec::new(),
            tty: false,
            node_id,
            node_name: "node".to_string(),
            slot_ids: Vec::new(),
            networks: Vec::new(),
            cpu_millis: 0,
            memory_bytes: 0,
            gpu: Default::default(),
            gpu_device_ids: Vec::new(),
            termination_grace_period_secs: None,
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: None,
            secret_files: Vec::new(),
            volumes: Vec::new(),
            ports: Vec::new(),
            owner: None,
            lease_id: None,
            lease_coordinator_node_id: None,
            task_epoch: 0,
            phase_version: 0,
            launch_attempt: 0,
            last_terminal_observed_launch: None,
        })
    }

    /// Workload queries should return only the canonical rows assigned to the requested node.
    #[tokio::test]
    async fn list_values_on_node_filters_other_nodes() {
        let registry = temp_registry();
        let node_a = Uuid::new_v4();
        let node_b = Uuid::new_v4();

        let task_a = workload_value(node_a, "task-a", WorkloadPhase::Running);
        let task_b = workload_value(node_b, "task-b", WorkloadPhase::Stopped);

        registry
            .store
            .upsert(&UuidKey::from(task_a.id), task_a.clone().into())
            .await
            .expect("upsert task a");
        registry
            .store
            .upsert(&UuidKey::from(task_b.id), task_b.clone().into())
            .await
            .expect("upsert task b");

        let values = registry
            .list_values_on_node(node_a)
            .expect("list values on node");
        assert_eq!(values.len(), 1);
        assert_eq!(values[0].id, task_a.id);
    }

    /// Split pruning should remove only rows for evicted nodes while keeping retained workloads.
    #[tokio::test]
    async fn purge_local_where_keeps_retained_rows() {
        let registry = temp_registry();
        let evicted = Uuid::new_v4();
        let retained = Uuid::new_v4();

        let evicted_task = workload_value(evicted, "task-a", WorkloadPhase::Running);
        let retained_task = workload_value(retained, "task-b", WorkloadPhase::Running);

        registry
            .store
            .upsert(&UuidKey::from(evicted_task.id), evicted_task.clone().into())
            .await
            .expect("upsert evicted task");
        registry
            .store
            .upsert(
                &UuidKey::from(retained_task.id),
                retained_task.clone().into(),
            )
            .await
            .expect("upsert retained task");

        let removed = registry
            .purge_local_where(|value| value.node_id == evicted)
            .await
            .expect("purge local workloads");

        assert_eq!(removed, vec![evicted_task.id]);
        let remaining = registry
            .list_values_on_node(retained)
            .expect("list retained workloads");
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].id, retained_task.id);
    }
}
