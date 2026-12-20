use crate::services::types::{
    ServicePreviousGeneration, ServiceRolloutPhase, ServiceSpecValue, ServiceStatus,
};
use chrono::{DateTime, Utc};
use std::cmp::Ordering;

/// Compares two service specs and returns which one should win CRDT selection.
pub(super) fn compare_service_specs(left: &ServiceSpecValue, right: &ServiceSpecValue) -> Ordering {
    // Two versions in a register are concurrent. A deployment that observed a stop
    // has already replaced it. A stop that is still present takes precedence.
    match (left.status.is_stop(), right.status.is_stop()) {
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        (true, true) => {
            return left
                .status
                .precedence_rank()
                .cmp(&right.status.precedence_rank())
                .then_with(|| compare_causal_tuple(left, right))
                .then_with(|| left.cmp(right));
        }
        (false, false) => {}
    }

    // A delayed update can still describe a generation that already lost to a stop or rollback.
    if left.supersedes_epoch(right.service_epoch) {
        return Ordering::Greater;
    }

    if right.supersedes_epoch(left.service_epoch) {
        return Ordering::Less;
    }

    if let Some(ordering) = compare_same_generation_terminal_preference(left, right) {
        return ordering;
    }

    if left.manifest_id == right.manifest_id {
        return compare_causal_tuple(left, right).then_with(|| left.cmp(right));
    }

    compare_manifest_mismatch(left, right)
}

/// Returns true when the incoming spec should replace the current one.
pub(super) fn should_accept_service_update(
    current: Option<&ServiceSpecValue>,
    incoming: &ServiceSpecValue,
) -> bool {
    if incoming.status.is_stop() {
        return false;
    }
    let Some(current) = current else {
        return true;
    };

    // Background work can finish after the operator stops the service. Only a new
    // deployment submitted through the API can start it again.
    if current.status.is_stop() {
        return false;
    }

    // Work started on an older deployment can also finish after a successful restart.
    if incoming.status.drains_tasks()
        && incoming.latest_known_epoch() < current.service_epoch
        && !rollback_candidate_matches_previous_generation(incoming, current)
    {
        return false;
    }

    compare_service_specs(incoming, current).is_gt()
}

/// Compares service specs that reference different deployment manifests.
fn compare_manifest_mismatch(left: &ServiceSpecValue, right: &ServiceSpecValue) -> Ordering {
    if rollback_candidate_matches_previous_generation(left, right) {
        return Ordering::Greater;
    }
    if rollback_candidate_matches_previous_generation(right, left) {
        return Ordering::Less;
    }

    if blocks_cross_manifest_reactivation(left, right) {
        return Ordering::Greater;
    }
    if blocks_cross_manifest_reactivation(right, left) {
        return Ordering::Less;
    }

    compare_causal_tuple(left, right)
        .then_with(|| {
            left.manifest_id
                .as_bytes()
                .cmp(right.manifest_id.as_bytes())
        })
        .then_with(|| left.cmp(right))
}

/// Keeps same-generation terminal intent dominant over stale non-terminal updates.
///
/// Readiness, rollout, or status-detail tasks can still be in flight when a user stops a
/// service. Those stale workers must not be able to resurrect the same generation back into a
/// non-terminal state just because they observed a later timestamp or incremented phase version.
fn compare_same_generation_terminal_preference(
    left: &ServiceSpecValue,
    right: &ServiceSpecValue,
) -> Option<Ordering> {
    if left.service_epoch != right.service_epoch {
        return None;
    }

    let terminal_rank =
        |status: ServiceStatus| status.drains_tasks().then(|| status.precedence_rank());
    let ordering = terminal_rank(left.status).cmp(&terminal_rank(right.status));
    (ordering != Ordering::Equal).then_some(ordering)
}

/// Detects the one cross-manifest case where a rollback candidate should win.
///
/// During rollback, the service row for the failed replacement generation stays visible as
/// `Deploying` with `rollout.phase == RollingBack`. That row also stores a
/// `previous_generation` snapshot describing the generation we are trying to restore. If the
/// replicated store later compares that failed replacement row with the restored generation, the
/// restored generation must win even though its service epoch is lower.
///
/// This is intentionally narrower than "any old row with rollout history wins". A normal fresh
/// deploy can also carry `previous_generation`, so `rolling_back_generation` must be actively
/// rolling back and the candidate must match the saved `previous_generation` snapshot exactly.
fn rollback_candidate_matches_previous_generation(
    candidate: &ServiceSpecValue,
    rolling_back_generation: &ServiceSpecValue,
) -> bool {
    if rolling_back_generation.status != ServiceStatus::Deploying
        || rolling_back_generation.rollout.phase != ServiceRolloutPhase::RollingBack
    {
        return false;
    }

    let Some(previous) = rolling_back_generation.previous_generation.as_ref() else {
        return false;
    };
    let last_epoch = previous.service_epoch.max(previous.superseded_epoch);
    if rolling_back_generation.service_epoch != last_epoch.saturating_add(1) {
        return false;
    }

    matches!(
        candidate.status,
        ServiceStatus::Running
            | ServiceStatus::Stopped
            | ServiceStatus::Failed
            | ServiceStatus::VolumeUnavailable
    ) && carries_rollout_history(candidate)
        && previous_generation_matches(candidate, previous)
}

/// Checks whether a service row is exactly the generation selected for rollback.
///
/// The `previous` argument comes from `rolling_back_generation.previous_generation`: it is the
/// snapshot captured before the replacement generation started. Rollback should only prefer the
/// candidate when it has the same manifest identity, templates, replica layout, placement and
/// admission policy, service epoch, and status as that snapshot.
///
/// This prevents an older rollout failure from restoring an unrelated deployment.
fn previous_generation_matches(
    candidate: &ServiceSpecValue,
    previous: &ServicePreviousGeneration,
) -> bool {
    previous.manifest_id == candidate.manifest_id
        && previous.manifest_name == candidate.manifest_name
        && previous.task_templates == candidate.task_templates
        && previous.replica_ids == candidate.replica_ids
        && previous.replica_assignment_segments == candidate.replica_assignment_segments
        && previous.update_strategy == candidate.update_strategy
        && previous.deployment_policy == candidate.deployment_policy
        && previous.admission_policy == candidate.admission_policy
        && previous.service_epoch == candidate.service_epoch
        && previous.status == candidate.status
}

/// Keeps a failed deployment from being displaced by work already assigned on a competing manifest.
fn blocks_cross_manifest_reactivation(
    current: &ServiceSpecValue,
    candidate: &ServiceSpecValue,
) -> bool {
    current.status == ServiceStatus::Failed
        && candidate.service_epoch > current.service_epoch
        && (candidate.status != ServiceStatus::Deploying || candidate.has_assigned_replicas())
}

/// Returns true when the spec carries persisted rollout evidence from a failed redeploy.
fn carries_rollout_history(spec: &ServiceSpecValue) -> bool {
    spec.rollout.total_steps > 0
        || spec.rollout.completed_steps > 0
        || spec.rollout.failed_steps > 0
        || spec.rollout.max_failures > 0
        || spec.rollout.last_error.is_some()
}

/// Compares service specs using the shared causal tuple `(epoch, phase, timestamp, status-rank)`.
fn compare_causal_tuple(left: &ServiceSpecValue, right: &ServiceSpecValue) -> Ordering {
    left.service_epoch
        .cmp(&right.service_epoch)
        .then_with(|| left.phase_version.cmp(&right.phase_version))
        .then_with(|| compare_timestamps(&left.updated_at, &right.updated_at))
        .then_with(|| {
            left.status
                .precedence_rank()
                .cmp(&right.status.precedence_rank())
        })
}

/// Parses RFC3339 timestamps for service state comparisons.
fn parse_timestamp(raw: &str) -> Option<DateTime<Utc>> {
    chrono::DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .ok()
}

/// Compares service timestamps, preferring the most recent valid timestamp.
fn compare_timestamps(left: &str, right: &str) -> Ordering {
    match (parse_timestamp(left), parse_timestamp(right)) {
        (Some(left_ts), Some(right_ts)) => left_ts.cmp(&right_ts),
        (None, Some(_)) => Ordering::Less,
        (Some(_), None) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::types::TaskTemplateSpecValue;
    use crate::workload::types::ExecutionSpec;
    use chrono::{Duration as ChronoDuration, Utc};
    use uuid::Uuid;

    /// Builds one service spec value with explicit lifecycle ordering metadata for comparisons.
    fn build_service_spec(
        manifest_id: Uuid,
        service_epoch: u64,
        phase_version: u64,
        status: ServiceStatus,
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

        let mut spec = ServiceSpecValue::new(
            manifest_id,
            "manifest",
            "demo-service",
            task_templates,
            vec![],
        );
        spec.service_epoch = service_epoch;
        spec.phase_version = phase_version;
        spec.status = status;
        spec.updated_at = (Utc::now() + ChronoDuration::seconds(phase_version as i64)).to_rfc3339();
        spec
    }

    /// Ensures stop intent wins over later same-generation running updates from stale workers.
    #[test]
    fn same_generation_stopped_beats_later_running_update() {
        let manifest_id = Uuid::new_v4();
        let current = build_service_spec(manifest_id, 7, 4, ServiceStatus::Stopped);
        let incoming = build_service_spec(manifest_id, 7, 9, ServiceStatus::Running);

        assert!(compare_service_specs(&current, &incoming).is_gt());
    }

    /// Ensures a same-generation failure cannot be overwritten by a stale running heartbeat.
    #[test]
    fn same_generation_failed_beats_later_running_update() {
        let manifest_id = Uuid::new_v4();
        let current = build_service_spec(manifest_id, 8, 3, ServiceStatus::Failed);
        let incoming = build_service_spec(manifest_id, 8, 10, ServiceStatus::Running);

        assert!(compare_service_specs(&current, &incoming).is_gt());
    }

    /// A concurrent bootstrap of the same manifest cannot bypass a stop.
    #[test]
    fn concurrent_bootstrap_of_the_same_manifest_honors_stop() {
        let manifest_id = Uuid::new_v4();
        let current = build_service_spec(manifest_id, 2, 5, ServiceStatus::Stopped);
        let incoming = build_service_spec(manifest_id, 3, 0, ServiceStatus::Deploying);

        assert!(compare_service_specs(&current, &incoming).is_gt());
    }

    /// Background progress cannot issue a second stop from a snapshot of a stopped service.
    #[test]
    fn workers_cannot_reissue_an_old_stop_after_restart() {
        let mut stopped = build_service_spec(Uuid::new_v4(), 0, 3, ServiceStatus::Stopped);
        stopped.record_superseded_epoch(1);
        let running = build_service_spec(Uuid::new_v4(), 1, 2, ServiceStatus::Running);

        assert!(!should_accept_service_update(Some(&running), &stopped));
    }

    /// Competing manifests at the same epoch cannot undo a stop with a later phase update.
    #[test]
    fn stopped_beats_late_same_epoch_updates_from_another_manifest() {
        let stopped = build_service_spec(Uuid::new_v4(), 1, 2, ServiceStatus::Stopped);
        for status in [
            ServiceStatus::Running,
            ServiceStatus::Stopping,
            ServiceStatus::Failed,
        ] {
            let delayed = build_service_spec(Uuid::new_v4(), 1, 4, status);

            assert!(
                compare_service_specs(&stopped, &delayed).is_gt(),
                "a delayed {status:?} should leave the service stopped"
            );
        }
    }
}
