use crate::agents::types::{
    AgentRecordValue, AgentRunSpecValue, AgentRunStatus, AgentSessionSpecValue, parse_timestamp,
};
use crate::cluster::ClusterViewId;
use crate::images::ImageOwner;
use crate::store::replicated::agents::{AgentStore, AgentTables};
use crate::store::replicated::cluster_views::ClusterViewStore;
use crate::workload::model::{WorkloadAgentRunMetadata, WorkloadVolumeMount};
use anyhow::{Result, anyhow, ensure};
use mantissa_store::table_set::TableSet;
use mantissa_store::uuid_key::UuidKey;
use redb::ReadableTable;
use std::cmp::Ordering;
use std::collections::HashSet;
use uuid::Uuid;

/// Thin accessor over the replicated agent store.
#[derive(Clone)]
pub struct AgentRegistry {
    store: AgentStore,
    local_node_id: Uuid,
}

impl AgentRegistry {
    /// Builds one registry backed by the durable CRDT agent store.
    pub fn new(store: AgentStore, local_node_id: Uuid) -> Self {
        Self {
            store,
            local_node_id,
        }
    }

    /// Returns the underlying store change clock so callers can invalidate cached projections.
    pub fn change_clock(&self) -> u64 {
        self.store.change_clock()
    }

    /// A session that keeps its disk binds to one node before the first run.
    /// Only that node can update the session, even while the disk is still being created.
    pub(super) fn check_node_binding(&self, session: &AgentSessionSpecValue) -> Result<()> {
        if let Some(bound_node_id) = session.bound_node_id {
            ensure!(
                bound_node_id == self.local_node_id,
                "agent session is bound to node {bound_node_id}"
            );
        }

        Ok(())
    }

    /// Only a locally accepted, pending input can start a VM that reads a private disk.
    /// A delayed workload definition must not launch after cancellation or publication.
    pub(crate) fn check_session_launch(
        &self,
        owner: &WorkloadAgentRunMetadata,
        launch: ImageOwner,
        mounts: &[WorkloadVolumeMount],
    ) -> Result<()> {
        ensure!(
            owner.run_id == launch.workload_id,
            "agent workload ID mismatch"
        );

        let session = self
            .get_session(owner.session_id)?
            .ok_or_else(|| anyhow!("agent session unavailable"))?;
        ensure!(
            session.bound_node_id == Some(self.local_node_id)
                && session.bound_node_id == owner.bound_node_id,
            "agent workload must run on the node bound to its session"
        );
        ensure!(
            session.active_run_id == Some(owner.run_id)
                && session.saved_run_id == owner.restore_run_id,
            "agent session no longer authorizes this launch"
        );

        let run = self
            .get_run(owner.run_id)?
            .ok_or_else(|| anyhow!("agent run unavailable"))?;
        ensure!(
            run.session_id == session.id
                && run.bound_node_id == owner.bound_node_id
                && run.restore_run_id == owner.restore_run_id,
            "agent workload owner mismatch"
        );
        ensure!(
            !run.cancel_requested && run.status == AgentRunStatus::Pending,
            "agent run is no longer pending"
        );

        // Admission can start the VM before returning its launch identity.
        // Once the run is bound, a different attempt must never replay its input.
        if run.workload_id.is_some() {
            ensure!(
                run.workload_id == Some(launch.workload_id) && run.image_owner() == launch,
                "agent workload launch changed"
            );
        }

        // A private save can only accompany the volume IDs, targets and
        // access modes that the operator specified for this session.
        ensure!(
            mounts == session.execution.volumes && mounts == run.execution.volumes,
            "session volume mounts changed"
        );

        Ok(())
    }

    /// Compare both records inside the write transaction. A concurrent cancellation,
    /// deletion or view change must invalidate work done while the controller awaited I/O.
    pub(super) async fn commit(
        &self,
        view: ClusterViewId,
        previous_session: Option<&AgentSessionSpecValue>,
        session: AgentSessionSpecValue,
        previous_run: Option<&AgentRunSpecValue>,
        run: Option<AgentRunSpecValue>,
    ) -> Result<bool> {
        self.check_node_binding(&session)?;
        if let Some(previous) = previous_session {
            ensure!(
                previous.id == session.id && previous.bound_node_id == session.bound_node_id,
                "cannot change agent session identity"
            );
            ensure!(
                session.phase_version > previous.phase_version,
                "stale agent session version"
            );
        }

        let session_id = session.id;
        let run_id = run.as_ref().map(|run| run.id);
        let mut entries = Vec::with_capacity(2);
        if let Some(run) = run {
            ensure!(
                run.id != session_id && run.session_id == session_id,
                "invalid agent run identity"
            );
            ensure!(
                run.bound_node_id == session.bound_node_id,
                "agent run and session have different node bindings"
            );

            if let Some(previous) = previous_run {
                ensure!(
                    previous.id == run.id && previous.restore_run_id == run.restore_run_id,
                    "cannot change agent run identity or restore source"
                );
                ensure!(
                    previous_session.and_then(|s| s.active_run_id) == Some(run.id)
                        && !previous.is_terminal()
                        && run.phase_version > previous.phase_version,
                    "stale agent run transition"
                );

                if run.status == AgentRunStatus::Succeeded && run.bound_node_id.is_some() {
                    ensure!(
                        previous.status == AgentRunStatus::Saving && !previous.cancel_requested,
                        "agent disk verification was superseded"
                    );
                    ensure!(
                        session.saved_run_id == Some(run.id) && session.active_run_id.is_none(),
                        "verified disk must be published with its completed run"
                    );
                }
            } else {
                ensure!(
                    previous_session.is_none_or(AgentSessionSpecValue::is_idle)
                        && run.status == AgentRunStatus::Pending
                        && session.active_run_id == Some(run.id)
                        && run.restore_run_id == session.saved_run_id,
                    "cannot accept this agent run"
                );
            }

            entries.push((UuidKey::from(run.id), AgentRecordValue::Run(Box::new(run))));
        }
        entries.push((
            UuidKey::from(session_id),
            AgentRecordValue::Session(Box::new(session)),
        ));

        let written = self
            .store
            .upsert_many_if_checked(
                entries,
                |key, current, _| {
                    let current = current.and_then(|values| best_record(values.as_slice()));
                    match current {
                        Some(AgentRecordValue::Session(value)) => {
                            previous_session == Some(value.as_ref())
                        }
                        Some(AgentRecordValue::Run(value)) => previous_run == Some(value.as_ref()),
                        None if key.to_uuid() == session_id => previous_session.is_none(),
                        None => previous_run.is_none(),
                    }
                },
                |tx| {
                    ClusterViewStore::require_write_view(tx, view)?;

                    // A missing value can also mean the key was deleted. An ordinary
                    // upsert would silently clear that tombstone and revive the record.
                    let tombs = tx
                        .open_table(AgentTables::tombs())
                        .map_err(std::io::Error::other)?;
                    for id in [Some(session_id), run_id].into_iter().flatten() {
                        if tombs
                            .get(id.as_bytes().as_slice())
                            .map_err(std::io::Error::other)?
                            .is_some()
                        {
                            return Err(std::io::Error::other(format!(
                                "agent record {id} was deleted"
                            )));
                        }
                    }

                    Ok(())
                },
            )
            .await
            .map_err(|error| anyhow!("agent transition failed: {error}"))?;

        Ok(written)
    }

    /// Keep the deletion request until every run is gone so a restart can resume the work.
    pub(super) async fn delete(
        &self,
        view: ClusterViewId,
        session: &AgentSessionSpecValue,
    ) -> Result<()> {
        self.check_node_binding(session)?;
        ensure!(
            session.is_terminal()
                && session.delete_requested
                && session.discard_run_ids.is_empty()
                && session.saved_run_id.is_none()
                && session.active_run_id.is_none(),
            "agent session cleanup is incomplete"
        );

        let run_ids = self.collect_records(|record| match record {
            AgentRecordValue::Run(run) if run.session_id == session.id => Some(run.id),
            _ => None,
        })?;
        for id in run_ids.into_iter().chain([session.id]) {
            self.store
                .remove_checked(&UuidKey::from(id), |tx| {
                    ClusterViewStore::require_write_view(tx, view)
                })
                .await
                .map_err(|error| anyhow!("agent removal failed: {error}"))?;
        }

        Ok(())
    }

    /// Returns the canonical current session record for one identifier.
    pub fn get_session(&self, id: Uuid) -> Result<Option<AgentSessionSpecValue>> {
        let Some(value) = self.get_record(id)? else {
            return Ok(None);
        };
        Ok(match value {
            AgentRecordValue::Session(value) => Some(*value),
            AgentRecordValue::Run(_) => None,
        })
    }

    /// Returns the canonical current run record for one identifier.
    pub fn get_run(&self, id: Uuid) -> Result<Option<AgentRunSpecValue>> {
        let Some(value) = self.get_record(id)? else {
            return Ok(None);
        };
        Ok(match value {
            AgentRecordValue::Run(value) => Some(*value),
            AgentRecordValue::Session(_) => None,
        })
    }

    /// Drop replicas whose private disk belongs to a different split child.
    /// A run can arrive before its session, so each row carries its own binding.
    pub(crate) async fn purge_local_for_split(&self, members: &HashSet<Uuid>) -> Result<usize> {
        let removed = self
            .store
            .purge_local_where(|snapshot| {
                let node = match best_record(snapshot.as_slice()) {
                    Some(AgentRecordValue::Session(session)) => session.bound_node_id,
                    Some(AgentRecordValue::Run(run)) => run.bound_node_id,
                    None => return false,
                };

                node.is_some_and(|id| !members.contains(&id))
            })
            .await?;

        Ok(removed.len())
    }

    /// Lists every canonical agent session sorted by operator-facing name and identifier.
    pub fn list_sessions(&self) -> Result<Vec<AgentSessionSpecValue>> {
        let mut sessions = self.collect_records(|record| match record {
            AgentRecordValue::Session(session) => Some(session.as_ref().clone()),
            AgentRecordValue::Run(_) => None,
        })?;

        sessions.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));
        Ok(sessions)
    }

    /// Lists every canonical run, optionally restricted to one owning session.
    pub fn list_runs(&self, session_id: Option<Uuid>) -> Result<Vec<AgentRunSpecValue>> {
        let mut runs = self.collect_records(|record| match record {
            AgentRecordValue::Run(run) if session_id.is_none_or(|id| id == run.session_id) => {
                Some(run.as_ref().clone())
            }
            _ => None,
        })?;

        runs.sort_by(|left, right| {
            left.session_name
                .cmp(&right.session_name)
                .then(left.created_at.cmp(&right.created_at))
                .then(left.id.cmp(&right.id))
        });
        Ok(runs)
    }

    /// Returns the canonical current record for one identifier regardless of variant.
    fn get_record(&self, id: Uuid) -> Result<Option<AgentRecordValue>> {
        let key = UuidKey::from(id);
        let snapshot = self
            .store
            .get_snapshot(&key)
            .map_err(|error| anyhow!("agent lookup failed: {error}"))?;
        Ok(snapshot.and_then(|snap| select_best_agent_record(snap.as_slice())))
    }

    /// Each Redb row has one key and may contain competing values. Keep only
    /// what the caller needs from the winner so a scan never copies all history.
    pub(super) fn collect_records<T>(
        &self,
        select: impl Fn(&AgentRecordValue) -> Option<T>,
    ) -> Result<Vec<T>> {
        let mut records = Vec::new();
        self.store
            .for_each_snapshot(|_, snapshot| {
                if let Some(record) = best_record(snapshot.as_slice()).and_then(&select) {
                    records.push(record);
                }
            })
            .map_err(|error| anyhow!("agent store scan failed: {error}"))?;

        Ok(records)
    }
}

/// Picks the canonical replicated agent record from one concurrent MVReg snapshot.
pub fn select_best_agent_record(values: &[AgentRecordValue]) -> Option<AgentRecordValue> {
    best_record(values).cloned()
}

/// Compare the winning record without cloning its execution template during a checked write.
fn best_record(values: &[AgentRecordValue]) -> Option<&AgentRecordValue> {
    values
        .iter()
        .max_by(|left, right| compare_agent_records(left, right))
}

/// Orders concurrent agent records so later phases dominate stale values deterministically.
pub fn compare_agent_records(left: &AgentRecordValue, right: &AgentRecordValue) -> Ordering {
    match (left, right) {
        (AgentRecordValue::Session(left), AgentRecordValue::Session(right)) => {
            compare_agent_sessions(left, right)
        }
        (AgentRecordValue::Run(left), AgentRecordValue::Run(right)) => {
            compare_agent_runs(left, right)
        }
        (AgentRecordValue::Session(_), AgentRecordValue::Run(_)) => Ordering::Less,
        (AgentRecordValue::Run(_), AgentRecordValue::Session(_)) => Ordering::Greater,
    }
}

/// Orders concurrent session records so the most advanced lifecycle state wins.
pub fn compare_agent_sessions(
    left: &AgentSessionSpecValue,
    right: &AgentSessionSpecValue,
) -> Ordering {
    left.event_sequence
        .cmp(&right.event_sequence)
        .then(left.phase_version.cmp(&right.phase_version))
        .then_with(|| {
            left.status
                .precedence_rank()
                .cmp(&right.status.precedence_rank())
        })
        .then_with(|| {
            let left_time = parse_timestamp(&left.updated_at);
            let right_time = parse_timestamp(&right.updated_at);
            left_time.cmp(&right_time)
        })
        .then_with(|| left.id.cmp(&right.id))
        .then_with(|| right.cmp(left))
}

/// Orders concurrent run records so later lifecycle transitions dominate stale values.
pub fn compare_agent_runs(left: &AgentRunSpecValue, right: &AgentRunSpecValue) -> Ordering {
    left.phase_version
        .cmp(&right.phase_version)
        .then_with(|| {
            left.status
                .precedence_rank()
                .cmp(&right.status.precedence_rank())
        })
        .then_with(|| {
            let left_time = parse_timestamp(&left.updated_at);
            let right_time = parse_timestamp(&right.updated_at);
            left_time.cmp(&right_time)
        })
        .then_with(|| left.id.cmp(&right.id))
        .then_with(|| right.cmp(left))
}
