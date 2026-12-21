use mantissa_client::gpu::GpuRequest;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use anyhow::anyhow;
use chrono::{DateTime, Utc};
use mantissa_health::Status as HealthStatus;
use rand::rng;
use rand::seq::SliceRandom;
use thiserror::Error;
use uuid::Uuid;

use crate::gpu::{GpuInventory, GpuPools, gpu_platform, gpu_priority, gpu_runtime_status};
use crate::network::types::NetworkServiceDependencyRequirement;
use crate::runtime::types::{RuntimeInstanceRef, RuntimeSupportProfile};
use crate::scheduler::digest::SchedulerDigestValue;
use crate::scheduler::placement::{
    PlacementNode, PlacementPolicy, PlacementPreferenceCounts, PlacementPreferenceInventory,
    PlacementStrategy, ServicePlacementPreference, compare_placement_preference_counts,
};
use crate::scheduler::{GpuDeviceState, SchedulerSnapshot, SlotCapacity, SlotId, SlotState};
use crate::services::types::{ServicePortProtocol, ServiceSpecValue, ServiceStatus};
use crate::workload::model::{
    ExecutionPlatform, IsolationMode, WorkloadEnvironmentVariable as TaskEnvironmentVariable,
    WorkloadOwner, WorkloadPhase, WorkloadSecretFile, WorkloadSecretReference, WorkloadValue,
    WorkloadVolumeMount as TaskVolumeMount,
};
use crate::workload::types::{
    WorkloadLivenessProbe, WorkloadPortBinding, WorkloadPortProtocol, WorkloadRestartPolicy,
    validate_execution_resource_request,
};

use super::remote_advisory::{
    RemoteCandidateHint, compare_remote_candidate_hints, current_unix_ms,
};
use super::{WorkloadManager, WorkloadStartRequest};

/// Minimum number of eligible nodes evaluated for spread placement before capacity shortlisting.
const SPREAD_PLACEMENT_SHORTLIST_NODES: usize = 32;

/// Scheduling failures that indicate transient prerequisites are blocking placement decisions.
#[derive(Error, Debug)]
pub(super) enum SchedulingError {
    #[error("scheduler snapshot unavailable")]
    SnapshotMissing,
    #[error("scheduler reservation failed: no available capacity across cluster")]
    NoCapacityAcrossCluster,
    #[error("scheduler reservation failed: insufficient capacity for batch")]
    InsufficientCapacityForBatch,
    #[error("scheduler reservation failed: insufficient capacity on target node {target_node}")]
    InsufficientCapacityOnTarget { target_node: Uuid },
    #[error(
        "scheduler reservation failed: target node {target_node} unavailable for task '{task}'"
    )]
    TargetNodeUnavailable { task: String, target_node: Uuid },
    #[error(
        "scheduler reservation failed: scheduler view for target node {target_node} missing for task '{task}'"
    )]
    TargetSchedulerViewMissing { task: String, target_node: Uuid },
    #[error("scheduler reservation failed: network specs {networks:?} missing or unavailable")]
    NetworksBlocked { networks: Vec<Uuid> },
    #[error("local node lacks required network specs for task '{task}'")]
    LocalNetworksBlocked { task: String },
    #[error("replicated volume storage is unavailable for task '{task}'")]
    VolumeStorageBlocked { task: String },
    #[error(
        "scheduler reservation failed: placement constraints unsatisfied for task '{task}' ({constraints})"
    )]
    PlacementConstraintsBlocked { task: String, constraints: String },
    #[error(
        "scheduler reservation failed: runtime requirements unavailable for task '{task}' \
         (platform={execution_platform}, isolation={isolation_mode}, profile={isolation_profile:?}, features={feature_flags:?})"
    )]
    RuntimeRequirementsBlocked {
        task: String,
        execution_platform: &'static str,
        isolation_mode: &'static str,
        isolation_profile: Option<String>,
        feature_flags: Vec<String>,
    },
    #[error("scheduler reservation failed: host ports unavailable for task '{task}'")]
    HostPortsBlocked { task: String },
}

type SeedLocalPlans<'a> = (
    Assignment,
    Vec<&'a StartIntent>,
    Vec<SlotChoice>,
    GpuInventory<String>,
);

struct LocalPlacementPrereqs<'a> {
    schedulable_networks: &'a HashSet<Uuid>,
    runtime_support: &'a RuntimeSupportProfile,
}

struct HostPortReservations<'a> {
    occupied: &'a HashMap<Uuid, Vec<HostPortKey>>,
    public: &'a [HostPortKey],
}

/// Point-in-time cluster placement inputs used while building scheduler candidates.
struct SchedulerCandidateBuildInputs<'a> {
    schedulable_networks: Arc<HashSet<Uuid>>,
    readiness: &'a HashMap<Uuid, HashSet<Uuid>>,
    health_snapshot: &'a HashMap<Uuid, HealthStatus>,
    local_ready: &'a HashSet<Uuid>,
    host_ports: HostPortReservations<'a>,
}

/// Normalized node-local host port key used to detect local socket conflicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct HostPortKey {
    host_ip: IpAddr,
    host_port: u16,
    protocol: WorkloadPortProtocol,
}

/// Execution plan for a single local task launch, holding the target slots and runtime metadata.
#[derive(Clone)]
pub(super) struct BatchStartPlan {
    pub(super) resolved_execution: Option<crate::workload::execution::ResolvedExecution>,
    pub(super) sandbox_policy: Option<crate::runtime::types::RuntimeSandboxPolicy>,
    pub(super) execution_assignment: Option<crate::workload::execution::ExecutionAssignment>,
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) image: String,
    pub(super) execution_platform: ExecutionPlatform,
    pub(super) isolation_mode: IsolationMode,
    pub(super) isolation_profile: Option<String>,
    pub(super) command: Vec<String>,
    pub(super) tty: bool,
    pub(super) slots: Vec<SlotChoice>,
    pub(super) requested_cpu_millis: u64,
    pub(super) requested_memory_bytes: u64,
    pub(super) requested_gpu: GpuRequest,
    pub(super) gpu_device_ids: Vec<String>,
    pub(super) instance_id: Option<RuntimeInstanceRef>,
    pub(super) created_at: DateTime<Utc>,
    pub(super) index: usize,
    pub(super) preassigned: bool,
    pub(super) restart_policy: Option<WorkloadRestartPolicy>,
    pub(super) termination_grace_period_secs: Option<u32>,
    pub(super) pre_stop_command: Option<Vec<String>>,
    pub(super) liveness: Option<WorkloadLivenessProbe>,
    pub(super) env: Vec<TaskEnvironmentVariable>,
    pub(super) registry_auth: Option<WorkloadSecretReference>,
    pub(super) secret_files: Vec<WorkloadSecretFile>,
    pub(super) volumes: Vec<TaskVolumeMount>,
    pub(super) networks: Vec<Uuid>,
    pub(super) ports: Vec<WorkloadPortBinding>,
    pub(super) owner: Option<WorkloadOwner>,
    pub(super) dependency_requirements: Vec<NetworkServiceDependencyRequirement>,
}

impl BatchStartPlan {
    /// Returns the slot identifiers that back this plan in sorted order for stable persistence.
    pub(super) fn slot_ids(&self) -> Vec<SlotId> {
        let mut ids: Vec<SlotId> = self.slots.iter().map(|slot| slot.slot_id).collect();
        ids.sort_unstable();
        ids
    }
}

#[derive(Clone)]
pub(super) struct StartIntent {
    pub(super) resolved_execution: Option<crate::workload::execution::ResolvedExecution>,
    pub(super) sandbox_policy: Option<crate::runtime::types::RuntimeSandboxPolicy>,
    pub(super) execution_assignment: Option<crate::workload::execution::ExecutionAssignment>,
    pub(super) index: usize,
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) image: String,
    pub(super) command: Vec<String>,
    pub(super) tty: bool,
    pub(super) cpu_millis: u64,
    pub(super) memory_bytes: u64,
    pub(super) gpu: GpuRequest,
    pub(super) gpu_device_ids: Vec<String>,
    pub(super) execution_platform: ExecutionPlatform,
    pub(super) isolation_mode: IsolationMode,
    pub(super) isolation_profile: Option<String>,
    pub(super) required_runtime_features: Vec<String>,
    pub(super) preassigned_slots: Vec<SlotId>,
    pub(super) restart_policy: Option<WorkloadRestartPolicy>,
    pub(super) termination_grace_period_secs: Option<u32>,
    pub(super) pre_stop_command: Option<Vec<String>>,
    pub(super) liveness: Option<WorkloadLivenessProbe>,
    pub(super) env: Vec<TaskEnvironmentVariable>,
    pub(super) registry_auth: Option<WorkloadSecretReference>,
    pub(super) secret_files: Vec<WorkloadSecretFile>,
    pub(super) volumes: Vec<TaskVolumeMount>,
    pub(super) networks: Vec<Uuid>,
    pub(super) ports: Vec<WorkloadPortBinding>,
    pub(super) placement: PlacementPolicy,
    pub(super) service_placement_preferences: Vec<ServicePlacementPreference>,
    pub(super) owner: Option<WorkloadOwner>,
    pub(super) dependency_requirements: Vec<NetworkServiceDependencyRequirement>,
    pub(super) target_node: Option<Uuid>,
    pub(super) allowed_volume_nodes: Option<HashSet<Uuid>>,
}

impl StartIntent {
    /// Check the task and its runtime overhead against aggregate capacity
    /// before the planner tries to select individual slots.
    fn fits_node_resources(
        &self,
        support: &RuntimeSupportProfile,
        architecture: &str,
        free_cpu_millis: u64,
        free_memory_bytes: u64,
    ) -> bool {
        let Some(assignment) = self.assignment_for_node(support, architecture) else {
            return false;
        };

        let resources = assignment.resources;
        resources.reserved_cpu_millis <= free_cpu_millis
            && resources.reserved_memory_bytes <= free_memory_bytes
    }

    /// Returns true when one node runtime profile satisfies this intent's runtime requirements.
    fn runtime_requirements_met(&self, runtime_support: &RuntimeSupportProfile) -> bool {
        self.assignment_for(runtime_support).is_some()
    }

    /// Selects only an authorized Linux manifest that the chosen node can actually execute.
    fn assignment_for_node(
        &self,
        support: &RuntimeSupportProfile,
        architecture: &str,
    ) -> Option<crate::workload::execution::ExecutionAssignment> {
        let mut assignment = self.assignment_for(support)?;

        if let Some(resolved) = &self.resolved_execution {
            let image = resolved.platform(architecture).ok()?;

            if let Some(platform) = &assignment.platform {
                if !platform.matches_architecture(architecture)
                    || platform.image_manifest_digest != image.manifest_digest
                    || platform.boot_manifest_digest != image.boot_manifest_digest
                {
                    return None;
                }
            } else {
                assignment.platform = Some(crate::workload::execution::SelectedExecutionPlatform {
                    architecture: image.architecture.clone(),
                    image_manifest_digest: image.manifest_digest.clone(),
                    boot_manifest_digest: image.boot_manifest_digest.clone(),
                });
            }
        }

        Some(assignment)
    }

    /// Selects one complete advertised contract and retains its exact resource calculation.
    fn assignment_for(
        &self,
        support: &RuntimeSupportProfile,
    ) -> Option<crate::workload::execution::ExecutionAssignment> {
        for contract in &support.contracts {
            if !contract.supports(
                self.execution_platform,
                self.isolation_mode,
                self.isolation_profile.as_deref(),
                &self.required_runtime_features,
            ) {
                continue;
            }
            if let Some(saved) = &self.execution_assignment {
                if (saved.contract.backend_kind.is_empty()
                    || saved.contract.backend_kind == contract.backend_kind)
                    && saved.contract.overhead == contract.overhead
                    && saved.resources.application_cpu_millis == self.cpu_millis
                    && saved.resources.application_memory_bytes == self.memory_bytes
                    && saved.contract.supports(
                        self.execution_platform,
                        self.isolation_mode,
                        self.isolation_profile.as_deref(),
                        &self.required_runtime_features,
                    )
                    && contract.supports(
                        saved.contract.execution_platform,
                        saved.contract.isolation_mode,
                        saved.contract.isolation_profile.as_deref(),
                        &saved.contract.feature_flags,
                    )
                {
                    return Some(saved.clone());
                }
                continue;
            }
            if let Ok(resources) = contract.overhead.reserve_workload(
                self.cpu_millis,
                self.memory_bytes,
                self.execution_platform == ExecutionPlatform::MicroVm,
                self.gpu.count > 0,
            ) {
                return Some(crate::workload::execution::ExecutionAssignment {
                    platform: None,
                    contract: contract
                        .clone()
                        .with_features(self.required_runtime_features.clone()),
                    resources,
                });
            }
        }

        None
    }

    /// Builds the scheduler-facing runtime rejection error for this intent.
    fn runtime_requirements_error(&self) -> SchedulingError {
        SchedulingError::RuntimeRequirementsBlocked {
            task: self.name.clone(),
            execution_platform: self.execution_platform.as_str(),
            isolation_mode: self.isolation_mode.as_str(),
            isolation_profile: self.isolation_profile.clone(),
            feature_flags: self.required_runtime_features.clone(),
        }
    }

    /// Builds the scheduler-facing placement rejection error for this intent.
    fn placement_error(&self) -> SchedulingError {
        SchedulingError::PlacementConstraintsBlocked {
            task: self.name.clone(),
            constraints: self.placement.rendered_constraints().join(", "),
        }
    }

    /// Returns whether this task may use its volumes on the selected node.
    fn can_use_volumes_on(&self, node_id: Uuid) -> bool {
        self.allowed_volume_nodes
            .as_ref()
            .is_none_or(|nodes| nodes.contains(&node_id))
    }

    /// Builds the scheduler error used when no allowed volume node can host the task.
    fn volume_storage_error(&self) -> SchedulingError {
        SchedulingError::VolumeStorageBlocked {
            task: self.name.clone(),
        }
    }
}

#[derive(Clone)]
pub(super) struct SlotChoice {
    pub(super) slot_id: SlotId,
    pub(super) capacity: SlotCapacity,
}

#[derive(Clone)]
pub(super) struct ResourceAllocation {
    pub(super) execution_assignment: Option<crate::workload::execution::ExecutionAssignment>,
    pub(super) slots: Vec<SlotChoice>,
}

/// Identifies whether a scheduling candidate refers to this node or a remote peer.
#[derive(Clone, Copy)]
enum CandidateLocation {
    Local,
    Remote { peer_id: Uuid },
}

/// Wrapper for a node's free slots together with the metadata needed to build
/// either a local or remote plan once a slot is assigned.
#[derive(Clone)]
struct Candidate {
    location: CandidateLocation,
    placement: PlacementNode,
    slots: Vec<SlotChoice>,
    gpu_devices: GpuInventory<String>,
    schedulable_networks: Arc<HashSet<Uuid>>,
    ready_networks: HashSet<Uuid>,
    occupied_host_ports: Vec<HostPortKey>,
    runtime_support: RuntimeSupportProfile,
    free_slot_count: u32,
    free_cpu_millis: u64,
    free_memory_bytes: u64,
    largest_free_slot_cpu_millis: u64,
    largest_free_slot_memory_bytes: u64,
}

impl Candidate {
    /// Builds one local candidate from the exact free slots and GPU devices currently available.
    fn new_local(
        placement: PlacementNode,
        slots: Vec<SlotChoice>,
        gpu_devices: GpuInventory<String>,
        schedulable_networks: Arc<HashSet<Uuid>>,
        ready_networks: HashSet<Uuid>,
        occupied_host_ports: Vec<HostPortKey>,
        runtime_support: RuntimeSupportProfile,
    ) -> Option<Self> {
        if slots.is_empty() {
            None
        } else {
            let mut candidate = Self {
                location: CandidateLocation::Local,
                placement,
                slots,
                gpu_devices,
                schedulable_networks,
                ready_networks,
                occupied_host_ports,
                runtime_support,
                free_slot_count: 0,
                free_cpu_millis: 0,
                free_memory_bytes: 0,
                largest_free_slot_cpu_millis: 0,
                largest_free_slot_memory_bytes: 0,
            };
            candidate.refresh_local_capacity();
            Some(candidate)
        }
    }

    /// Builds one remote candidate from a replicated scheduler digest.
    fn new_remote(
        peer_id: Uuid,
        placement: PlacementNode,
        digest: SchedulerDigestValue,
        schedulable_networks: Arc<HashSet<Uuid>>,
        ready_networks: HashSet<Uuid>,
        occupied_host_ports: Vec<HostPortKey>,
        runtime_support: RuntimeSupportProfile,
    ) -> Option<Self> {
        if digest.free_slot_count == 0 {
            None
        } else {
            Some(Self {
                location: CandidateLocation::Remote { peer_id },
                placement,
                slots: Vec::new(),
                gpu_devices: GpuInventory::remote(digest.available_gpus().cloned()),
                schedulable_networks,
                ready_networks,
                occupied_host_ports,
                runtime_support,
                free_slot_count: digest.free_slot_count,
                free_cpu_millis: digest.free_cpu_millis,
                free_memory_bytes: digest.free_memory_bytes,
                largest_free_slot_cpu_millis: digest.largest_free_slot_cpu_millis,
                largest_free_slot_memory_bytes: digest.largest_free_slot_memory_bytes,
            })
        }
    }

    /// Refreshes the aggregate capacity counters after local exact-slot allocation mutates the vectors.
    fn refresh_local_capacity(&mut self) {
        self.free_slot_count = self.slots.len() as u32;
        self.free_cpu_millis = self.slots.iter().fold(0u64, |total, slot| {
            total.saturating_add(slot.capacity.cpu_millis)
        });
        self.free_memory_bytes = self.slots.iter().fold(0u64, |total, slot| {
            total.saturating_add(slot.capacity.memory_bytes)
        });
        self.largest_free_slot_cpu_millis = self
            .slots
            .iter()
            .map(|slot| slot.capacity.cpu_millis)
            .max()
            .unwrap_or(0);
        self.largest_free_slot_memory_bytes = self
            .slots
            .iter()
            .map(|slot| slot.capacity.memory_bytes)
            .max()
            .unwrap_or(0);
    }

    /// Returns true when the network specs required by an intent are schedulable.
    fn can_host(&self, networks: &[Uuid]) -> bool {
        networks
            .iter()
            .all(|net| self.schedulable_networks.contains(net))
    }

    /// Counts requested networks whose local dataplane is already ready on this candidate.
    fn ready_network_count(&self, networks: &[Uuid]) -> usize {
        networks
            .iter()
            .filter(|network_id| self.ready_networks.contains(network_id))
            .count()
    }

    /// Returns true when the candidate has no conflicting host port reservations.
    fn can_bind_ports(&self, ports: &[WorkloadPortBinding]) -> bool {
        host_ports_available(&self.occupied_host_ports, ports)
    }

    /// Records host port reservations after a successful scheduling decision.
    fn reserve_ports(&mut self, ports: &[WorkloadPortBinding]) {
        record_host_ports(&mut self.occupied_host_ports, ports);
    }

    /// Returns true when this candidate satisfies one intent's hard placement policy.
    fn matches_placement(&self, intent: &StartIntent) -> bool {
        intent.placement.matches(&self.placement)
    }

    /// Returns true when this candidate satisfies one intent's runtime requirements.
    fn supports_runtime_requirements(&self, intent: &StartIntent) -> bool {
        intent
            .assignment_for_node(&self.runtime_support, &self.placement.platform_arch)
            .is_some()
    }

    /// Count GPU choices only on nodes that can host this task. The planner
    /// still selects exact slots when it tries the candidate.
    fn eligible_gpus(&self, intent: &StartIntent) -> Option<&GpuInventory<String>> {
        let node = self.placement.node_id;
        if intent.target_node.is_some_and(|target| target != node)
            || !intent.can_use_volumes_on(node)
            || !self.matches_placement(intent)
            || !self.can_host(&intent.networks)
            || !self.can_bind_ports(&intent.ports)
        {
            return None;
        }

        intent
            .fits_node_resources(
                &self.runtime_support,
                &self.placement.platform_arch,
                self.free_cpu_millis,
                self.free_memory_bytes,
            )
            .then_some(&self.gpu_devices)
    }

    /// Returns the minimum remote slot count implied by aggregate digest bounds for this request.
    fn required_remote_slot_count(&self, cpu_millis: u64, memory_bytes: u64) -> Option<u32> {
        let mut required_slots = 1u64;

        if cpu_millis > 0 {
            if self.largest_free_slot_cpu_millis == 0 {
                return None;
            }
            required_slots =
                required_slots.max(cpu_millis.div_ceil(self.largest_free_slot_cpu_millis));
        }

        if memory_bytes > 0 {
            if self.largest_free_slot_memory_bytes == 0 {
                return None;
            }
            required_slots =
                required_slots.max(memory_bytes.div_ceil(self.largest_free_slot_memory_bytes));
        }

        u32::try_from(required_slots).ok()
    }

    /// Consumes aggregate remote digest capacity for one placement without relying on slot details.
    fn allocate_remote(
        &mut self,
        cpu_millis: u64,
        memory_bytes: u64,
        gpu: &GpuRequest,
        platform: ExecutionPlatform,
    ) -> Option<ResourceAllocation> {
        let required_slots = self.required_remote_slot_count(cpu_millis, memory_bytes)?;
        if self.free_slot_count < required_slots
            || self.free_cpu_millis < cpu_millis
            || self.free_memory_bytes < memory_bytes
        {
            return None;
        }

        if !self.gpu_devices.allocate(platform, gpu) {
            return None;
        }

        self.free_slot_count -= required_slots;
        self.free_cpu_millis -= cpu_millis;
        self.free_memory_bytes -= memory_bytes;
        self.largest_free_slot_cpu_millis =
            self.largest_free_slot_cpu_millis.min(self.free_cpu_millis);
        self.largest_free_slot_memory_bytes = self
            .largest_free_slot_memory_bytes
            .min(self.free_memory_bytes);

        Some(ResourceAllocation {
            execution_assignment: None,
            slots: Vec::new(),
        })
    }

    /// Select CPU and memory slots and matching GPUs together. A failed
    /// request must leave all resources available to the next candidate.
    fn allocate_resources(
        &mut self,
        cpu_millis: u64,
        memory_bytes: u64,
        gpu: &GpuRequest,
        platform: ExecutionPlatform,
    ) -> Option<ResourceAllocation> {
        if cpu_millis == 0 || memory_bytes == 0 {
            return None;
        }
        if matches!(self.location, CandidateLocation::Remote { .. }) {
            return self.allocate_remote(cpu_millis, memory_bytes, gpu, platform);
        }
        if self.slots.is_empty() {
            return None;
        }

        let mut remaining_cpu = cpu_millis;
        let mut remaining_mem = memory_bytes;

        let mut selected_indices: Vec<usize> = Vec::new();
        let mut available_indices: Vec<usize> = (0..self.slots.len()).collect();

        while remaining_cpu > 0 || remaining_mem > 0 {
            if available_indices.is_empty() {
                return None;
            }

            let mut best_choice = None;
            let mut best_score = 0u128;

            for &idx in &available_indices {
                let slot = &self.slots[idx];
                let cpu_contrib = std::cmp::min(slot.capacity.cpu_millis, remaining_cpu);
                let mem_contrib = std::cmp::min(slot.capacity.memory_bytes, remaining_mem);
                let score = (cpu_contrib as u128) << 64 | mem_contrib as u128;

                if score > best_score {
                    best_score = score;
                    best_choice = Some(idx);
                }
            }

            let best_idx = best_choice?;

            let slot = &self.slots[best_idx];
            if slot.capacity.cpu_millis == 0 && slot.capacity.memory_bytes == 0 {
                // Abort allocation when a slot contributes nothing to avoid an infinite loop.
                return None;
            }

            selected_indices.push(best_idx);
            remaining_cpu = remaining_cpu.saturating_sub(slot.capacity.cpu_millis);
            remaining_mem = remaining_mem.saturating_sub(slot.capacity.memory_bytes);
            available_indices.retain(|&idx| idx != best_idx);
        }

        // Commit the slot choices only after every requested GPU can be bound.
        if !self.gpu_devices.allocate(platform, gpu) {
            return None;
        }

        selected_indices.sort_unstable_by(|a, b| b.cmp(a));
        let mut allocated = Vec::with_capacity(selected_indices.len());
        for idx in selected_indices {
            allocated.push(self.slots.remove(idx));
        }
        allocated.reverse();

        self.refresh_local_capacity();

        Some(ResourceAllocation {
            execution_assignment: None,
            slots: allocated,
        })
    }

    /// Attempts to reserve this candidate for one intent, including node-local host ports.
    fn allocate_intent(&mut self, intent: &StartIntent) -> Option<ResourceAllocation> {
        if !self.can_bind_ports(&intent.ports) {
            return None;
        }

        let execution_assignment =
            intent.assignment_for_node(&self.runtime_support, &self.placement.platform_arch)?;
        let resources = execution_assignment.resources;
        let mut allocation = self.allocate_resources(
            resources.reserved_cpu_millis,
            resources.reserved_memory_bytes,
            &intent.gpu,
            intent.execution_platform,
        )?;
        allocation.execution_assignment = Some(execution_assignment);
        self.reserve_ports(&intent.ports);
        Some(allocation)
    }

    fn is_empty(&self) -> bool {
        self.free_slot_count == 0
    }

    /// Summarizes the remaining free capacity carried by this candidate.
    fn capacity(&self) -> CandidateCapacity {
        CandidateCapacity {
            free_slot_count: self.free_slot_count,
            free_cpu_millis: self.free_cpu_millis,
            free_memory_bytes: self.free_memory_bytes,
            free_gpus: self.gpu_devices.counts(),
        }
    }

    /// Returns the scheduler-visible node id behind this candidate for stable tie-breaking.
    fn node_id(&self, local_node_id: Uuid) -> Uuid {
        match self.location {
            CandidateLocation::Local => local_node_id,
            CandidateLocation::Remote { peer_id } => peer_id,
        }
    }

    /// Simulates one allocation to score how tightly this candidate can pack the intent.
    fn binpack_score(&self, intent: &StartIntent) -> Option<BinpackScore> {
        let mut simulated = self.clone();
        simulated.allocate_intent(intent)?;
        let remaining = simulated.capacity();
        Some(BinpackScore {
            free_slot_count: remaining.free_slot_count,
            free_cpu_millis: remaining.free_cpu_millis,
            free_memory_bytes: remaining.free_memory_bytes,
            free_gpu_count: *remaining.free_gpus.for_platform(intent.execution_platform),
        })
    }
}

/// Aggregate lower-bound demand for the intents that still need placement.
#[derive(Clone, Copy, Debug, Default)]
struct WorkloadDemand {
    task_count: u32,
    cpu_millis: u64,
    memory_bytes: u64,
    gpus: GpuPools<u32>,
}

impl WorkloadDemand {
    /// Aggregates one lower-bound resource demand across the intents that still need placement.
    fn from_intents(intents: &[&StartIntent]) -> Self {
        let mut demand = Self::default();
        for intent in intents {
            demand.task_count = demand.task_count.saturating_add(1);
            demand.cpu_millis = demand.cpu_millis.saturating_add(
                intent
                    .execution_assignment
                    .as_ref()
                    .map_or(intent.cpu_millis, |assignment| {
                        assignment.resources.reserved_cpu_millis
                    }),
            );
            demand.memory_bytes = demand.memory_bytes.saturating_add(
                intent
                    .execution_assignment
                    .as_ref()
                    .map_or(intent.memory_bytes, |assignment| {
                        assignment.resources.reserved_memory_bytes
                    }),
            );
            let gpus = demand.gpus.for_platform_mut(intent.execution_platform);
            *gpus = gpus.saturating_add(intent.gpu.count);
        }
        demand
    }
}

/// Aggregate free capacity already represented by concrete scheduling candidates.
#[derive(Clone, Copy, Debug, Default)]
struct CandidateCapacity {
    free_slot_count: u32,
    free_cpu_millis: u64,
    free_memory_bytes: u64,
    free_gpus: GpuPools<u32>,
}

/// Residual capacity score used to prefer the tightest viable binpack candidate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BinpackScore {
    free_slot_count: u32,
    free_cpu_millis: u64,
    free_memory_bytes: u64,
    free_gpu_count: u32,
}

/// Service ownership context required to evaluate soft affinity hints for one intent.
#[derive(Clone, Copy)]
struct PreferenceContext<'a> {
    service_name: &'a str,
    template_name: &'a str,
}

impl CandidateCapacity {
    /// Adds one concrete candidate's free capacity into the running aggregate.
    fn add_candidate(&mut self, candidate: &Candidate) {
        let capacity = candidate.capacity();
        self.free_slot_count = self
            .free_slot_count
            .saturating_add(capacity.free_slot_count);
        self.free_cpu_millis = self
            .free_cpu_millis
            .saturating_add(capacity.free_cpu_millis);
        self.free_memory_bytes = self
            .free_memory_bytes
            .saturating_add(capacity.free_memory_bytes);
        self.free_gpus.oci = self.free_gpus.oci.saturating_add(capacity.free_gpus.oci);
        self.free_gpus.microvm = self
            .free_gpus
            .microvm
            .saturating_add(capacity.free_gpus.microvm);
    }
}

/// Returns true when the concrete candidate pool already covers the aggregate workload lower bound.
fn capacity_covers_workload(available: CandidateCapacity, demand: WorkloadDemand) -> bool {
    available.free_slot_count >= demand.task_count
        && available.free_cpu_millis >= demand.cpu_millis
        && available.free_memory_bytes >= demand.memory_bytes
        && available.free_gpus.oci >= demand.gpus.oci
        && available.free_gpus.microvm >= demand.gpus.microvm
}

/// Returns true when the left residual-capacity score packs more tightly than the right score.
///
/// Binpack prefers the candidate that leaves the least residual capacity after
/// simulating the placement. The dimensions are ordered intentionally: first
/// by free slot count, then remaining CPU, then memory, then GPUs. That keeps
/// the primary signal close to "how many more tasks can this node still hold"
/// and only uses raw resource totals to break ties inside the same slot budget.
fn prefers_binpack_score(left: BinpackScore, right: BinpackScore) -> bool {
    let leaves_fewer_slots = left.free_slot_count.cmp(&right.free_slot_count);
    if leaves_fewer_slots != std::cmp::Ordering::Equal {
        return leaves_fewer_slots.is_lt();
    }

    let leaves_less_cpu = left.free_cpu_millis.cmp(&right.free_cpu_millis);
    if leaves_less_cpu != std::cmp::Ordering::Equal {
        return leaves_less_cpu.is_lt();
    }

    let leaves_less_memory = left.free_memory_bytes.cmp(&right.free_memory_bytes);
    if leaves_less_memory != std::cmp::Ordering::Equal {
        return leaves_less_memory.is_lt();
    }

    let leaves_fewer_gpus = left.free_gpu_count.cmp(&right.free_gpu_count);
    if leaves_fewer_gpus != std::cmp::Ordering::Equal {
        return leaves_fewer_gpus.is_lt();
    }

    false
}

#[derive(Clone, Copy)]
struct SpreadCandidateTiebreakers {
    workload_count: usize,
    ready_network_count: usize,
    ring_index: usize,
    node_id: Uuid,
}

/// Returns true when a spread candidate should replace the current best untargeted choice.
///
/// Operator-declared preferences win first. When preferences tie, the node with fewer active
/// workloads wins so independent single-task submissions still spread over time. Already-ready
/// networks only break equal-load choices before queue position keeps batch-local rotation stable.
fn prefers_spread_candidate(
    preference_cmp: Ordering,
    candidate: SpreadCandidateTiebreakers,
    best: SpreadCandidateTiebreakers,
) -> bool {
    let has_better_preferences = preference_cmp.is_gt();
    if has_better_preferences {
        return true;
    }

    let preferences_tie = preference_cmp == Ordering::Equal;
    if !preferences_tie {
        return false;
    }

    let load_comparison = candidate.workload_count.cmp(&best.workload_count);
    if load_comparison != Ordering::Equal {
        return load_comparison.is_lt();
    }

    let ready_network_comparison = candidate.ready_network_count.cmp(&best.ready_network_count);
    if ready_network_comparison != Ordering::Equal {
        return ready_network_comparison.is_gt();
    }

    let appears_earlier_in_ring = candidate.ring_index < best.ring_index;
    if appears_earlier_in_ring {
        return true;
    }

    let shares_same_ring_position = candidate.ring_index == best.ring_index;
    if !shares_same_ring_position {
        return false;
    }

    candidate.node_id < best.node_id
}

/// Returns true when a binpack candidate should replace the current best untargeted choice.
///
/// Explicit preferences still outrank raw packing density. Once preferences tie, the tighter
/// binpack score wins. Already-ready networks only break identical packing scores before the
/// lower node id resolves perfectly identical candidates.
fn prefers_binpack_candidate(
    preference_cmp: Ordering,
    candidate_score: BinpackScore,
    best_score: BinpackScore,
    candidate_ready_network_count: usize,
    best_ready_network_count: usize,
    candidate_node_id: Uuid,
    best_node_id: Uuid,
) -> bool {
    let has_better_preferences = preference_cmp.is_gt();
    if has_better_preferences {
        return true;
    }

    let preferences_tie = preference_cmp == Ordering::Equal;
    if !preferences_tie {
        return false;
    }

    let has_tighter_binpack_score = prefers_binpack_score(candidate_score, best_score);
    if has_tighter_binpack_score {
        return true;
    }

    let has_same_binpack_score = candidate_score == best_score;
    if !has_same_binpack_score {
        return false;
    }

    let ready_network_comparison = candidate_ready_network_count.cmp(&best_ready_network_count);
    if ready_network_comparison != Ordering::Equal {
        return ready_network_comparison.is_gt();
    }

    candidate_node_id < best_node_id
}

/// Returns the service ownership metadata needed to evaluate placement preferences for an intent.
fn preference_context(intent: &StartIntent) -> Option<PreferenceContext<'_>> {
    let owner = intent.owner.as_ref()?.as_service_replica()?;
    Some(PreferenceContext {
        service_name: owner.service_name.as_str(),
        template_name: owner.template.as_str(),
    })
}

/// Returns true when the workload should influence future affinity and anti-affinity decisions.
fn workload_counts_toward_preferences(workload: &WorkloadValue) -> bool {
    matches!(
        workload.state,
        WorkloadPhase::Pending
            | WorkloadPhase::Pulling
            | WorkloadPhase::Creating
            | WorkloadPhase::VolumeUnavailable
            | WorkloadPhase::Running
            | WorkloadPhase::Stopping
    )
}

/// Returns true when one workload state should reserve its declared host ports.
fn workload_reserves_host_ports(workload: &WorkloadValue) -> bool {
    workload_counts_toward_preferences(workload)
}

/// Normalizes one workload port binding into the scheduler conflict key.
fn host_port_key(binding: &WorkloadPortBinding) -> Option<HostPortKey> {
    Some(HostPortKey {
        host_ip: binding.host_ip.trim().parse().ok()?,
        host_port: binding.host_port,
        protocol: binding.protocol,
    })
}

/// Returns true when two host port keys contend for the same node-local socket.
fn host_port_keys_conflict(left: HostPortKey, right: HostPortKey) -> bool {
    left.host_port == right.host_port
        && left.protocol == right.protocol
        && same_ip_family(left.host_ip, right.host_ip)
        && (left.host_ip == right.host_ip
            || left.host_ip.is_unspecified()
            || right.host_ip.is_unspecified())
}

/// Returns true when both addresses belong to the same IP family.
fn same_ip_family(left: IpAddr, right: IpAddr) -> bool {
    matches!(
        (left, right),
        (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_))
    )
}

/// Returns true when the requested ports have no conflicts with current node reservations.
fn host_ports_available(occupied: &[HostPortKey], ports: &[WorkloadPortBinding]) -> bool {
    let mut requested = Vec::new();
    for binding in ports {
        let Some(key) = host_port_key(binding) else {
            return false;
        };
        if occupied
            .iter()
            .any(|existing| host_port_keys_conflict(*existing, key))
            || requested
                .iter()
                .any(|existing| host_port_keys_conflict(*existing, key))
        {
            return false;
        }
        requested.push(key);
    }
    true
}

/// Appends normalized port keys for one accepted workload or planned allocation.
fn record_host_ports(occupied: &mut Vec<HostPortKey>, ports: &[WorkloadPortBinding]) {
    occupied.extend(ports.iter().filter_map(host_port_key));
}

/// Appends already-normalized host port keys while keeping the reservation list stable.
fn record_host_port_keys(occupied: &mut Vec<HostPortKey>, keys: &[HostPortKey]) {
    for key in keys {
        if !occupied.contains(key) {
            occupied.push(*key);
        }
    }
}

/// Appends normalized host port keys for one node in the scheduler reservation map.
fn record_host_ports_for_node(
    occupied: &mut HashMap<Uuid, Vec<HostPortKey>>,
    node_id: Uuid,
    keys: &[HostPortKey],
) {
    record_host_port_keys(occupied.entry(node_id).or_default(), keys);
}

/// Returns host port reservations for one node plus cluster-wide public port reservations.
fn node_host_ports(
    occupied: &HashMap<Uuid, Vec<HostPortKey>>,
    node_id: Uuid,
    public_host_ports: &[HostPortKey],
) -> Vec<HostPortKey> {
    let mut ports = occupied.get(&node_id).cloned().unwrap_or_default();
    record_host_port_keys(&mut ports, public_host_ports);
    ports
}

/// Returns true when the local health snapshot marks one node unavailable for new placements.
fn node_is_down(node_id: Uuid, health_snapshot: &HashMap<Uuid, HealthStatus>) -> bool {
    matches!(health_snapshot.get(&node_id), Some(HealthStatus::Down))
}

/// Builds the per-node host port reservations visible from the replicated workload set.
fn build_occupied_host_ports(
    workloads: &HashMap<Uuid, WorkloadValue>,
) -> HashMap<Uuid, Vec<HostPortKey>> {
    let mut occupied: HashMap<Uuid, Vec<HostPortKey>> = HashMap::new();
    for workload in workloads.values() {
        if workload.ports.is_empty() || !workload_reserves_host_ports(workload) {
            continue;
        }
        let entry = occupied.entry(workload.node_id).or_default();
        record_host_ports(entry, &workload.ports);
    }
    occupied
}

/// Builds wildcard host port reservations for public NodePort endpoints.
fn build_public_host_ports(services: &[ServiceSpecValue]) -> Vec<HostPortKey> {
    let mut keys = Vec::new();
    for service in services {
        if !service_reserves_public_ports(service.status()) {
            continue;
        }
        for template in &service.task_templates {
            let Some(port) = template.public_port() else {
                continue;
            };
            for protocol in public_port_protocols(template.public_protocols()) {
                push_public_host_port_keys(&mut keys, port, protocol);
            }
        }
    }
    keys.sort_by_key(|key| (key.host_ip, key.host_port, key.protocol));
    keys.dedup();
    keys
}

/// Returns true when one service status still owns its public endpoint claims.
fn service_reserves_public_ports(status: ServiceStatus) -> bool {
    !matches!(status, ServiceStatus::Stopping | ServiceStatus::Stopped)
}

/// Expands service public protocols into workload-level transport protocols.
fn public_port_protocols(
    protocols: impl IntoIterator<Item = ServicePortProtocol>,
) -> Vec<WorkloadPortProtocol> {
    let mut expanded = Vec::new();
    for protocol in protocols {
        match protocol {
            ServicePortProtocol::Tcp => expanded.push(WorkloadPortProtocol::Tcp),
            ServicePortProtocol::Udp => expanded.push(WorkloadPortProtocol::Udp),
            ServicePortProtocol::TcpUdp => {
                expanded.push(WorkloadPortProtocol::Tcp);
                expanded.push(WorkloadPortProtocol::Udp);
            }
        }
    }
    expanded.sort();
    expanded.dedup();
    expanded
}

/// Adds IPv4 and IPv6 wildcard reservations for one public NodePort socket.
fn push_public_host_port_keys(
    keys: &mut Vec<HostPortKey>,
    host_port: u16,
    protocol: WorkloadPortProtocol,
) {
    keys.push(HostPortKey {
        host_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        host_port,
        protocol,
    });
    keys.push(HostPortKey {
        host_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        host_port,
        protocol,
    });
}

/// Validates one incoming start intent host port set before it reaches placement.
fn validate_workload_ports(ports: &[WorkloadPortBinding], task: &str) -> anyhow::Result<()> {
    let mut names = HashSet::new();
    let mut requested = Vec::new();
    for binding in ports {
        let name = binding.name.trim();
        if name.is_empty() {
            return Err(anyhow!(
                "task '{task}' declares a host port with an empty name"
            ));
        }
        if !names.insert(name.to_string()) {
            return Err(anyhow!(
                "task '{task}' declares host port '{}' multiple times",
                name
            ));
        }
        if binding.target_port == 0 {
            return Err(anyhow!(
                "task '{task}' host port '{}' must set a non-zero target port",
                name
            ));
        }
        if binding.host_port == 0 {
            return Err(anyhow!(
                "task '{task}' host port '{}' must set a non-zero host port",
                name
            ));
        }
        let Some(key) = host_port_key(binding) else {
            return Err(anyhow!(
                "task '{task}' host port '{}' has invalid host_ip '{}'",
                name,
                binding.host_ip
            ));
        };
        if requested
            .iter()
            .any(|existing| host_port_keys_conflict(*existing, key))
        {
            return Err(anyhow!(
                "task '{task}' declares conflicting host port {}",
                binding.host_port
            ));
        }
        requested.push(key);
    }
    Ok(())
}

/// Builds the current service-replica inventory used by soft placement preferences.
fn build_preference_inventory(
    workloads: &HashMap<Uuid, WorkloadValue>,
) -> PlacementPreferenceInventory {
    let mut inventory = PlacementPreferenceInventory::default();

    for workload in workloads.values() {
        if !workload_counts_toward_preferences(workload) {
            continue;
        }

        let Some(owner) = workload
            .owner
            .as_ref()
            .and_then(WorkloadOwner::as_service_replica)
        else {
            continue;
        };

        inventory.record_service_replica(workload.node_id, &owner.service_name, &owner.template);
    }

    inventory
}

/// Counts active workloads by assigned node for generic spread placement decisions.
fn build_active_workload_counts(workloads: &HashMap<Uuid, WorkloadValue>) -> HashMap<Uuid, usize> {
    let mut counts = HashMap::new();
    for workload in workloads.values() {
        if workload_counts_toward_preferences(workload) {
            *counts.entry(workload.node_id).or_insert(0) += 1;
        }
    }
    counts
}

/// Returns the preference counts visible on one candidate for the provided scheduling intent.
fn candidate_preference_counts(
    inventory: &PlacementPreferenceInventory,
    candidate_node_id: Uuid,
    context: Option<PreferenceContext<'_>>,
) -> PlacementPreferenceCounts {
    let Some(context) = context else {
        return PlacementPreferenceCounts::default();
    };

    inventory.counts_for(
        candidate_node_id,
        context.service_name,
        context.template_name,
    )
}

/// Returns true when the digest can plausibly host the intent without fetching slot details.
fn digest_can_host_intent(
    node_id: Uuid,
    digest: &SchedulerDigestValue,
    placement: &PlacementNode,
    schedulable_networks: &HashSet<Uuid>,
    runtime_support: &RuntimeSupportProfile,
    intent: &StartIntent,
) -> bool {
    digest.free_slot_count > 0
        && intent.can_use_volumes_on(node_id)
        && intent.placement.matches(placement)
        && digest.can_supply(intent.execution_platform, &intent.gpu)
        && intent
            .networks
            .iter()
            .all(|network_id| schedulable_networks.contains(network_id))
        && intent.fits_node_resources(
            runtime_support,
            &placement.platform_arch,
            digest.free_cpu_millis,
            digest.free_memory_bytes,
        )
}

/// Returns the network ids whose active specs are missing from the local replicated view.
fn missing_schedulable_networks<'a>(
    intents: impl IntoIterator<Item = &'a StartIntent>,
    schedulable_networks: &HashSet<Uuid>,
) -> Vec<Uuid> {
    let mut missing = intents
        .into_iter()
        .flat_map(|intent| intent.networks.iter().copied())
        .filter(|network_id| !schedulable_networks.contains(network_id))
        .collect::<Vec<_>>();
    missing.sort_unstable();
    missing.dedup();
    missing
}

#[derive(Clone)]
pub(super) struct RemoteStartPlan {
    pub(super) resolved_execution: Option<crate::workload::execution::ResolvedExecution>,
    pub(super) sandbox_policy: Option<crate::runtime::types::RuntimeSandboxPolicy>,
    pub(super) execution_assignment: Option<crate::workload::execution::ExecutionAssignment>,
    pub(super) index: usize,
    pub(super) id: Uuid,
    pub(super) name: String,
    pub(super) image: String,
    pub(super) execution_platform: ExecutionPlatform,
    pub(super) isolation_mode: IsolationMode,
    pub(super) isolation_profile: Option<String>,
    pub(super) command: Vec<String>,
    pub(super) tty: bool,
    pub(super) cpu_millis: u64,
    pub(super) memory_bytes: u64,
    pub(super) gpu: GpuRequest,
    pub(super) peer_id: Uuid,
    pub(super) restart_policy: Option<WorkloadRestartPolicy>,
    pub(super) termination_grace_period_secs: Option<u32>,
    pub(super) pre_stop_command: Option<Vec<String>>,
    pub(super) liveness: Option<WorkloadLivenessProbe>,
    pub(super) env: Vec<TaskEnvironmentVariable>,
    pub(super) registry_auth: Option<WorkloadSecretReference>,
    pub(super) secret_files: Vec<WorkloadSecretFile>,
    pub(super) volumes: Vec<TaskVolumeMount>,
    pub(super) networks: Vec<Uuid>,
    pub(super) ports: Vec<WorkloadPortBinding>,
    pub(super) owner: Option<WorkloadOwner>,
    pub(super) dependency_requirements: Vec<NetworkServiceDependencyRequirement>,
}

#[derive(Clone)]
pub(super) struct PreparedRemoteStartPlan {
    pub(super) resolved_execution: Option<crate::workload::execution::ResolvedExecution>,
    pub(super) sandbox_policy: Option<crate::runtime::types::RuntimeSandboxPolicy>,
    pub(super) execution_assignment: Option<crate::workload::execution::ExecutionAssignment>,
    pub(super) index: usize,
    pub(super) id: Uuid,
    pub(super) lease_id: Uuid,
    pub(super) lease_coordinator_node_id: Uuid,
    pub(super) name: String,
    pub(super) image: String,
    pub(super) execution_platform: ExecutionPlatform,
    pub(super) isolation_mode: IsolationMode,
    pub(super) isolation_profile: Option<String>,
    pub(super) command: Vec<String>,
    pub(super) tty: bool,
    pub(super) cpu_millis: u64,
    pub(super) memory_bytes: u64,
    pub(super) gpu: GpuRequest,
    pub(super) slot_ids: Vec<SlotId>,
    pub(super) gpu_device_ids: Vec<String>,
    pub(super) peer_id: Uuid,
    pub(super) restart_policy: Option<WorkloadRestartPolicy>,
    pub(super) termination_grace_period_secs: Option<u32>,
    pub(super) pre_stop_command: Option<Vec<String>>,
    pub(super) liveness: Option<WorkloadLivenessProbe>,
    pub(super) env: Vec<TaskEnvironmentVariable>,
    pub(super) registry_auth: Option<WorkloadSecretReference>,
    pub(super) secret_files: Vec<WorkloadSecretFile>,
    pub(super) volumes: Vec<TaskVolumeMount>,
    pub(super) networks: Vec<Uuid>,
    pub(super) ports: Vec<WorkloadPortBinding>,
    pub(super) owner: Option<WorkloadOwner>,
}

pub(super) struct Assignment {
    pub(super) local_version: u64,
    pub(super) local: Vec<BatchStartPlan>,
    pub(super) remote: Vec<RemoteStartPlan>,
}

/// Returns the minimum candidate-node count needed before capacity-based shortlisting can stop.
fn minimum_candidate_nodes_for_intents(
    intents: &[&StartIntent],
    demand: WorkloadDemand,
    available_nodes: usize,
) -> usize {
    let has_untargeted_spread = intents.iter().any(|intent| {
        intent.target_node.is_none() && intent.placement.strategy == PlacementStrategy::Spread
    });
    let demand_nodes = demand.task_count as usize;
    let target_nodes = if has_untargeted_spread {
        demand_nodes.max(SPREAD_PLACEMENT_SHORTLIST_NODES)
    } else {
        demand_nodes
    };

    target_nodes.min(available_nodes)
}

impl WorkloadManager {
    /// Normalizes user requests into deterministic scheduling intents, applying IDs and defaults.
    pub(super) fn build_start_intents(
        requests: Vec<WorkloadStartRequest>,
    ) -> Result<Vec<StartIntent>, anyhow::Error> {
        let mut intents = Vec::with_capacity(requests.len());

        for (index, request) in requests.into_iter().enumerate() {
            let WorkloadStartRequest {
                name,
                execution,
                execution_platform,
                isolation_mode,
                isolation_profile,
                gpu_device_ids,
                id,
                slot_ids,
                owner,
                service_placement_preferences,
                target_node,
                dependency_requirements,
            } = request;
            validate_execution_resource_request(
                &format!("workload '{name}'"),
                execution.cpu_millis,
                execution.memory_bytes,
            )?;

            let gpu_count = execution.gpu.count;
            if slot_ids.is_empty() {
                anyhow::ensure!(
                    gpu_device_ids.is_empty(),
                    "gpu_device_ids require preassigned slots for task {name}"
                );
            } else {
                anyhow::ensure!(
                    crate::gpu::valid_gpu_bindings(execution_platform, gpu_count, &gpu_device_ids),
                    "preassigned task '{name}' requires {gpu_count} distinct GPUs for {} execution",
                    execution_platform.as_str(),
                );
            }

            if let Some(resolved) = &execution.resolved_execution {
                resolved.validate(execution_platform == ExecutionPlatform::MicroVm)?;
            }
            validate_workload_ports(&execution.ports, &name)?;
            if execution_platform == ExecutionPlatform::MicroVm {
                anyhow::ensure!(
                    execution.ports.is_empty(),
                    "microVM execution does not support direct host-port bindings"
                );
            }
            if execution.sandbox_policy.is_some() {
                anyhow::ensure!(
                    isolation_mode == IsolationMode::Sandboxed,
                    "an explicit sandbox policy requires sandboxed isolation"
                );
            }
            let isolation_profile = isolation_profile.or_else(|| {
                crate::runtime::support::default_isolation_profile(
                    execution_platform,
                    isolation_mode,
                )
                .map(str::to_string)
            });

            let mut required_runtime_features = execution.required_runtime_features();
            if let Some(WorkloadOwner::Sandbox { .. }) = &owner {
                required_runtime_features.extend([
                    mantissa_sandbox_policy::SANDBOX_SESSION.to_owned(),
                    "interactive_exec".to_owned(),
                ]);
            }

            intents.push(StartIntent {
                resolved_execution: execution.resolved_execution.clone(),
                sandbox_policy: execution.sandbox_policy.clone(),
                execution_assignment: None,
                index,
                id: id.unwrap_or_else(Uuid::new_v4),
                name,
                image: execution.image,
                command: execution.command,
                tty: execution.tty,
                cpu_millis: execution.cpu_millis,
                memory_bytes: execution.memory_bytes,
                gpu: execution.gpu,
                gpu_device_ids,
                execution_platform,
                isolation_mode,
                isolation_profile,
                required_runtime_features,
                preassigned_slots: slot_ids,
                restart_policy: execution.restart_policy,
                termination_grace_period_secs: execution.termination_grace_period_secs,
                pre_stop_command: execution.pre_stop_command,
                liveness: execution.liveness,
                env: execution.env,
                registry_auth: execution.registry_auth,
                secret_files: execution.secret_files,
                volumes: execution.volumes,
                networks: execution.networks,
                ports: execution.ports,
                placement: execution.placement,
                service_placement_preferences,
                owner,
                dependency_requirements,
                target_node,
                allowed_volume_nodes: None,
            });
        }

        Ok(intents)
    }

    /// Collects active public NodePort reservations as scheduler-visible host port keys.
    fn collect_public_host_ports(&self) -> Result<Vec<HostPortKey>, anyhow::Error> {
        let services = self.core.service_registry.list()?;
        Ok(build_public_host_ports(services.as_slice()))
    }

    /// Check a proposed binding without reserving slots or pulling the disk.
    /// If this worker cannot host the session, suggest an eligible alternative
    /// before the caller commits its submission IDs to a particular worker.
    pub(crate) async fn check_session_placement(
        &self,
        request: WorkloadStartRequest,
    ) -> anyhow::Result<()> {
        let has_volumes = !request.execution.volumes.is_empty();
        let mut intents = Self::build_start_intents(vec![request])?;
        if has_volumes {
            self.apply_volume_locality_to_intents(&mut intents).await?;
        }

        let Err(error) = self.compute_assignment(&intents).await else {
            return Ok(());
        };

        // The caller must submit directly to the chosen worker. Forwarding
        // automatically could bind a retry to a different node after a timeout.
        intents[0].target_node = None;

        // A bound volume can still restrict the alternative to this worker.
        if has_volumes {
            self.apply_volume_locality_to_intents(&mut intents).await?;
        }

        if let Ok(placement) = self.compute_assignment(&intents).await
            && let Some(candidate) = placement.remote.first()
        {
            let node = candidate.peer_id;
            return Err(error.context(format!("cannot bind session here, try node {node}")));
        }

        anyhow::bail!("cannot bind session to this node: {error}")
    }

    /// Computes the full placement assignment for a batch of tasks across local and remote nodes.
    pub(super) async fn compute_assignment(
        &self,
        intents: &[StartIntent],
    ) -> Result<Assignment, anyhow::Error> {
        if intents.is_empty() {
            return Ok(Assignment {
                local_version: 0,
                local: Vec::new(),
                remote: Vec::new(),
            });
        }

        let snapshot = self
            .core
            .scheduler
            .snapshot()
            .await?
            .ok_or(SchedulingError::SnapshotMissing)?;

        let local_version = snapshot.version;
        let schedulable_networks = Arc::new(self.collect_schedulable_networks()?);
        let missing_networks = missing_schedulable_networks(intents, schedulable_networks.as_ref());
        if !missing_networks.is_empty() {
            return Err(SchedulingError::NetworksBlocked {
                networks: missing_networks,
            }
            .into());
        }
        let readiness_map = self.collect_network_readiness()?;
        let health_snapshot = self.core.registry.health_monitor().snapshot();
        let workload_values = self.load_workload_value_index().await?;
        let mut preference_inventory = build_preference_inventory(workload_values.as_ref());
        let mut active_workload_counts = build_active_workload_counts(workload_values.as_ref());
        let mut occupied_host_ports = build_occupied_host_ports(workload_values.as_ref());
        let public_host_ports = self.collect_public_host_ports()?;
        record_host_ports_for_node(
            &mut occupied_host_ports,
            self.local_node_id,
            public_host_ports.as_slice(),
        );
        let local_ready = readiness_map
            .get(&self.local_node_id)
            .cloned()
            .unwrap_or_else(HashSet::new);
        let local_runtime_support = self.runtime.runtime_set.advertised_support();
        let (mut assignment, remaining_intents, available_slots, available_gpus) = self
            .seed_local_plans(
                intents,
                &snapshot,
                local_version,
                LocalPlacementPrereqs {
                    schedulable_networks: schedulable_networks.as_ref(),
                    runtime_support: &local_runtime_support,
                },
                &mut occupied_host_ports,
            )?;

        if remaining_intents.is_empty() {
            assignment.local.sort_by_key(|plan| plan.index);
            return Ok(assignment);
        }

        let candidates = self.build_candidate_queue(
            available_slots,
            available_gpus,
            SchedulerCandidateBuildInputs {
                schedulable_networks: schedulable_networks.clone(),
                readiness: &readiness_map,
                health_snapshot: &health_snapshot,
                local_ready: &local_ready,
                host_ports: HostPortReservations {
                    occupied: &occupied_host_ports,
                    public: public_host_ports.as_slice(),
                },
            },
            &remaining_intents,
        )?;
        if candidates.is_empty() {
            return Err(SchedulingError::NoCapacityAcrossCluster.into());
        }

        self.allocate_remaining(
            &mut assignment,
            candidates,
            remaining_intents,
            &mut preference_inventory,
            &mut active_workload_counts,
            &health_snapshot,
        )?;
        assignment.local.sort_by_key(|plan| plan.index);
        assignment.remote.sort_by_key(|plan| plan.index);
        Ok(assignment)
    }

    /// Prepare an initial `Assignment` containing all tasks that specified
    /// a concrete local slot. The remaining intents plus the list of free local
    /// slots are returned for the distributed placement step.
    fn seed_local_plans<'a>(
        &'a self,
        intents: &'a [StartIntent],
        snapshot: &SchedulerSnapshot,
        local_version: u64,
        prereqs: LocalPlacementPrereqs<'_>,
        occupied_host_ports: &mut HashMap<Uuid, Vec<HostPortKey>>,
    ) -> Result<SeedLocalPlans<'a>, anyhow::Error> {
        let mut slot_lookup = HashMap::new();
        let mut available_local_slots = Vec::new();
        for slot in snapshot.slots.iter() {
            slot_lookup.insert(slot.slot_id, slot.clone());
            if matches!(slot.state, SlotState::Free) {
                available_local_slots.push(SlotChoice {
                    slot_id: slot.slot_id,
                    capacity: slot.capacity,
                });
            }
        }

        let docker_gpu_error = intents
            .iter()
            .any(|intent| {
                intent.execution_platform == ExecutionPlatform::Oci && intent.gpu.count > 0
            })
            .then(|| gpu_runtime_status().reason())
            .flatten();

        let available_local_gpus = GpuInventory::local(
            snapshot
                .gpu_devices
                .iter()
                .filter(|device| device.state == GpuDeviceState::Free)
                .filter(|device| {
                    docker_gpu_error.is_none()
                        || gpu_platform(&device.device_id) != ExecutionPlatform::Oci
                })
                .map(|device| {
                    (
                        device.device_id.as_str(),
                        &device.capabilities,
                        device.device_id.clone(),
                    )
                }),
        );

        let mut local_plans = Vec::new();
        for intent in intents.iter() {
            if intent.preassigned_slots.is_empty() {
                continue;
            }

            if !intent.runtime_requirements_met(prereqs.runtime_support) {
                return Err(intent.runtime_requirements_error().into());
            }
            if !intent.can_use_volumes_on(self.local_node_id) {
                return Err(intent.volume_storage_error().into());
            }

            if intent.execution_platform == ExecutionPlatform::Oci
                && intent.gpu.count > 0
                && let Some(reason) = docker_gpu_error
            {
                return Err(anyhow!(
                    "local GPU runtime not ready for task '{}': {reason}",
                    intent.name
                ));
            }

            if !intent
                .networks
                .iter()
                .all(|net| prereqs.schedulable_networks.contains(net))
            {
                return Err(SchedulingError::LocalNetworksBlocked {
                    task: intent.name.clone(),
                }
                .into());
            }

            let local_ports = occupied_host_ports.entry(self.local_node_id).or_default();
            if !host_ports_available(local_ports, &intent.ports) {
                return Err(SchedulingError::HostPortsBlocked {
                    task: intent.name.clone(),
                }
                .into());
            }

            let mut seen = HashSet::new();
            let mut chosen_slots = Vec::new();

            for slot_id in intent.preassigned_slots.iter().copied() {
                if !seen.insert(slot_id) {
                    return Err(anyhow::anyhow!(
                        "duplicate preassigned slot {slot_id} for task {}",
                        intent.name
                    ));
                }

                let slot = slot_lookup
                    .get(&slot_id)
                    .ok_or_else(|| anyhow::anyhow!("unknown preassigned slot {slot_id}"))?;

                if let SlotState::Reserved(reservation) = &slot.state {
                    if reservation.owner != self.local_node_id {
                        return Err(anyhow::anyhow!(
                            "preassigned slot {slot_id} owned by different node"
                        ));
                    }

                    if let Some(task_id) = reservation.task_id
                        && task_id != intent.id
                    {
                        return Err(anyhow::anyhow!(
                            "preassigned slot {slot_id} reserved for task {task_id}"
                        ));
                    }
                }

                available_local_slots.retain(|slot| slot.slot_id != slot_id);
                chosen_slots.push(SlotChoice {
                    slot_id,
                    capacity: slot.capacity,
                });
            }

            if chosen_slots.is_empty() {
                return Err(anyhow::anyhow!(
                    "task '{}' must specify at least one preassigned slot",
                    intent.name
                ));
            }

            let (total_cpu, total_mem) = chosen_slots
                .iter()
                .try_fold((0u64, 0u64), |(cpu, memory), slot| {
                    Some((
                        cpu.checked_add(slot.capacity.cpu_millis)?,
                        memory.checked_add(slot.capacity.memory_bytes)?,
                    ))
                })
                .ok_or_else(|| anyhow::anyhow!("preassigned slot capacity overflow"))?;
            let execution_assignment = intent
                .assignment_for_node(prereqs.runtime_support, std::env::consts::ARCH)
                .ok_or_else(|| intent.runtime_requirements_error())?;
            if execution_assignment.resources.reserved_cpu_millis > total_cpu
                || execution_assignment.resources.reserved_memory_bytes > total_mem
            {
                return Err(anyhow::anyhow!(
                    "preassigned slots for task '{}' provide insufficient capacity",
                    intent.name
                ));
            }

            // Preassigned plans skip local reservations. Selecting another
            // free GPU here would let two tasks start with the same device.
            for id in &intent.gpu_device_ids {
                let device = super::assigned_gpu(snapshot, intent.id, id, &intent.gpu)?;
                anyhow::ensure!(
                    matches!(&device.state, GpuDeviceState::Reserved(reservation)
                        if reservation.owner == self.local_node_id
                            && reservation.task_id == Some(intent.id)),
                    "task '{}' does not own GPU {id}",
                    intent.name,
                );
            }

            record_host_ports(local_ports, &intent.ports);
            local_plans.push(BatchStartPlan {
                resolved_execution: intent.resolved_execution.clone(),
                sandbox_policy: intent.sandbox_policy.clone(),
                execution_assignment: Some(execution_assignment),
                id: intent.id,
                name: intent.name.clone(),
                image: intent.image.clone(),
                execution_platform: intent.execution_platform,
                isolation_mode: intent.isolation_mode,
                isolation_profile: intent.isolation_profile.clone(),
                command: intent.command.clone(),
                tty: intent.tty,
                slots: chosen_slots,
                requested_cpu_millis: intent.cpu_millis,
                requested_memory_bytes: intent.memory_bytes,
                requested_gpu: intent.gpu.clone(),
                gpu_device_ids: intent.gpu_device_ids.clone(),
                instance_id: None,
                created_at: Utc::now(),
                index: intent.index,
                preassigned: true,
                restart_policy: intent.restart_policy.clone(),
                termination_grace_period_secs: intent.termination_grace_period_secs,
                pre_stop_command: intent.pre_stop_command.clone(),
                liveness: intent.liveness.clone(),
                env: intent.env.clone(),
                registry_auth: intent.registry_auth.clone(),
                secret_files: intent.secret_files.clone(),
                volumes: intent.volumes.clone(),
                networks: intent.networks.clone(),
                ports: intent.ports.clone(),
                owner: intent.owner.clone(),
                dependency_requirements: intent.dependency_requirements.clone(),
            });
        }

        let assignment = Assignment {
            local_version,
            local: local_plans,
            remote: Vec::new(),
        };
        let remaining_intents: Vec<&StartIntent> = intents
            .iter()
            .filter(|intent| intent.preassigned_slots.is_empty())
            .collect();

        Ok((
            assignment,
            remaining_intents,
            available_local_slots,
            available_local_gpus,
        ))
    }

    /// Builds remote digest hints ranked by shortlist utility for the current workload.
    fn build_remote_candidate_hints(
        &self,
        intents: &[&StartIntent],
        schedulable_networks: &HashSet<Uuid>,
        readiness: &HashMap<Uuid, HashSet<Uuid>>,
        health_snapshot: &HashMap<Uuid, HealthStatus>,
    ) -> Result<Vec<RemoteCandidateHint>, anyhow::Error> {
        let now_unix_ms = current_unix_ms();
        let prepare_feedback = self.local_state.remote_prepare_feedback.snapshot();
        let known_peers: HashSet<Uuid> = self.core.registry.known_peers()?.into_iter().collect();
        let targeted_nodes: HashSet<Uuid> = intents
            .iter()
            .filter_map(|intent| intent.target_node)
            .filter(|node_id| *node_id != self.local_node_id)
            .collect();
        let mut hints = Vec::new();

        for observed in self.core.scheduler.observed_scheduler_digests()? {
            let peer_id = observed.digest.node_id;
            if peer_id == self.local_node_id {
                continue;
            }
            if !known_peers.contains(&peer_id) {
                continue;
            }
            if !self.core.registry.peer_schedulable(peer_id) {
                continue;
            }
            if node_is_down(peer_id, health_snapshot) {
                continue;
            }

            let digest = observed.digest.clone();

            let ready_networks = readiness
                .get(&peer_id)
                .cloned()
                .unwrap_or_else(HashSet::new);
            let placement = PlacementNode::new(
                peer_id,
                self.core
                    .registry
                    .peer_hostname(peer_id)
                    .unwrap_or_default(),
                self.core.registry.peer_address(peer_id).unwrap_or_default(),
                self.core
                    .registry
                    .peer_platform_os(peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_platform_arch(peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_labels(peer_id)
                    .map(|labels| labels.labels)
                    .unwrap_or_default(),
            );
            let runtime_support = self
                .core
                .registry
                .peer_runtime_support(peer_id)
                .unwrap_or_default();
            let hostable_intent_count = intents
                .iter()
                .filter(|intent| {
                    digest_can_host_intent(
                        peer_id,
                        &digest,
                        &placement,
                        schedulable_networks,
                        &runtime_support,
                        intent,
                    )
                })
                .count() as u32;
            let targeted = targeted_nodes.contains(&peer_id);
            let feedback = prepare_feedback.get(&peer_id).copied();

            if !targeted && (digest.free_slot_count == 0 || hostable_intent_count == 0) {
                continue;
            }

            hints.push(RemoteCandidateHint::new(
                observed,
                ready_networks,
                hostable_intent_count,
                targeted,
                feedback,
                now_unix_ms,
            ));
        }

        let mut rng = rng();
        hints.shuffle(&mut rng);
        hints.sort_by(compare_remote_candidate_hints);

        Ok(hints)
    }

    /// Builds the round-robin candidate queue from local exact capacity plus digest-backed remotes.
    fn build_candidate_queue(
        &self,
        local_slots: Vec<SlotChoice>,
        local_gpus: GpuInventory<String>,
        context: SchedulerCandidateBuildInputs<'_>,
        intents: &[&StartIntent],
    ) -> Result<VecDeque<Candidate>, anyhow::Error> {
        let mut queue = VecDeque::new();
        let mut provided_capacity = CandidateCapacity::default();
        let has_hard_constraints = intents
            .iter()
            .any(|intent| !intent.placement.is_unconstrained() || intent.gpu.is_constrained());
        let local_runtime_support = self.runtime.runtime_set.advertised_support();
        let local_placement = PlacementNode::new(
            self.local_node_id,
            self.local_node_name.clone(),
            self.core
                .registry
                .peer_address(self.local_node_id)
                .unwrap_or_default(),
            self.core
                .registry
                .peer_platform_os(self.local_node_id)
                .unwrap_or_default(),
            self.core
                .registry
                .peer_platform_arch(self.local_node_id)
                .unwrap_or_default(),
            self.core
                .registry
                .peer_labels(self.local_node_id)
                .map(|labels| labels.labels)
                .unwrap_or_default(),
        );
        if self.core.registry.peer_schedulable(self.local_node_id)
            && !node_is_down(self.local_node_id, context.health_snapshot)
            && let Some(local_candidate) = Candidate::new_local(
                local_placement,
                local_slots,
                local_gpus,
                context.schedulable_networks.clone(),
                context.local_ready.clone(),
                context
                    .host_ports
                    .occupied
                    .get(&self.local_node_id)
                    .cloned()
                    .unwrap_or_default(),
                local_runtime_support,
            )
        {
            provided_capacity.add_candidate(&local_candidate);
            queue.push_back(local_candidate);
        }

        let demand = WorkloadDemand::from_intents(intents);
        let hints = self.build_remote_candidate_hints(
            intents,
            context.schedulable_networks.as_ref(),
            context.readiness,
            context.health_snapshot,
        )?;
        let minimum_candidate_nodes =
            minimum_candidate_nodes_for_intents(intents, demand, hints.len() + 1);
        let required_target_nodes: HashSet<Uuid> = hints
            .iter()
            .filter(|hint| hint.targeted)
            .map(|hint| hint.peer_id)
            .collect();
        let mut included_target_nodes = HashSet::new();

        for hint in hints {
            if !has_hard_constraints
                && capacity_covers_workload(provided_capacity, demand)
                && queue.len() >= minimum_candidate_nodes
                && included_target_nodes.len() == required_target_nodes.len()
            {
                break;
            }

            let placement = PlacementNode::new(
                hint.peer_id,
                self.core
                    .registry
                    .peer_hostname(hint.peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_address(hint.peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_platform_os(hint.peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_platform_arch(hint.peer_id)
                    .unwrap_or_default(),
                self.core
                    .registry
                    .peer_labels(hint.peer_id)
                    .map(|labels| labels.labels)
                    .unwrap_or_default(),
            );
            if let Some(candidate) = Candidate::new_remote(
                hint.peer_id,
                placement,
                hint.digest.clone(),
                context.schedulable_networks.clone(),
                hint.ready_networks.clone(),
                node_host_ports(
                    context.host_ports.occupied,
                    hint.peer_id,
                    context.host_ports.public,
                ),
                self.core
                    .registry
                    .peer_runtime_support(hint.peer_id)
                    .unwrap_or_default(),
            ) {
                provided_capacity.add_candidate(&candidate);
                queue.push_back(candidate);
            }

            if hint.targeted {
                included_target_nodes.insert(hint.peer_id);
            }
        }

        Ok(queue)
    }

    /// Returns whether an eligible remote target is still missing from this node's scheduler view.
    ///
    /// Membership and scheduler digests replicate independently, so a peer can be known and ready
    /// for scheduling before its first digest arrives. Unknown, local, or unschedulable targets are
    /// not convergence gaps and must retain their existing scheduling errors.
    fn target_scheduler_view_is_missing(&self, target_node: Uuid) -> anyhow::Result<bool> {
        if target_node == self.local_node_id {
            return Ok(false);
        }

        if !self.core.registry.known_peers()?.contains(&target_node) {
            return Ok(false);
        }

        if !self.core.registry.peer_schedulable(target_node) {
            return Ok(false);
        }

        let target_digest_is_present = self
            .core
            .scheduler
            .observed_scheduler_digests()?
            .iter()
            .any(|observed| observed.digest.node_id == target_node);

        Ok(!target_digest_is_present)
    }

    /// Allocates slots for an intent pinned to a specific node while keeping the
    /// shared candidate ring usable for later intents.
    fn allocate_targeted_intent(
        &self,
        candidates: &mut VecDeque<Candidate>,
        intent: &StartIntent,
        target_node: Uuid,
        health_snapshot: &HashMap<Uuid, HealthStatus>,
    ) -> Result<(Candidate, ResourceAllocation), anyhow::Error> {
        if node_is_down(target_node, health_snapshot) {
            return Err(SchedulingError::TargetNodeUnavailable {
                task: intent.name.clone(),
                target_node,
            }
            .into());
        }
        if !intent.can_use_volumes_on(target_node) {
            return Err(intent.volume_storage_error().into());
        }

        let candidate_count = candidates.len();
        if candidate_count == 0 {
            return Err(SchedulingError::InsufficientCapacityForBatch.into());
        }

        let mut matched: Option<Candidate> = None;
        for _ in 0..candidate_count {
            let candidate = candidates
                .pop_front()
                .expect("candidate deque should not be empty");

            if candidate.node_id(self.local_node_id) == target_node {
                matched = Some(candidate);
                break;
            }

            candidates.push_back(candidate);
        }

        let Some(mut candidate) = matched else {
            if self.target_scheduler_view_is_missing(target_node)? {
                return Err(SchedulingError::TargetSchedulerViewMissing {
                    task: intent.name.clone(),
                    target_node,
                }
                .into());
            }

            return Err(SchedulingError::TargetNodeUnavailable {
                task: intent.name.clone(),
                target_node,
            }
            .into());
        };

        if !candidate.supports_runtime_requirements(intent) {
            candidates.push_back(candidate);
            return Err(intent.runtime_requirements_error().into());
        }

        if !candidate.matches_placement(intent) {
            candidates.push_back(candidate);
            return Err(intent.placement_error().into());
        }

        if !candidate.can_host(&intent.networks) {
            candidates.push_back(candidate);
            return Err(SchedulingError::NetworksBlocked {
                networks: intent.networks.clone(),
            }
            .into());
        }

        if !candidate.can_bind_ports(&intent.ports) {
            candidates.push_back(candidate);
            return Err(SchedulingError::HostPortsBlocked {
                task: intent.name.clone(),
            }
            .into());
        }

        if let Some(allocation) = candidate.allocate_intent(intent) {
            return Ok((candidate, allocation));
        }

        candidates.push_back(candidate);
        Err(SchedulingError::InsufficientCapacityOnTarget { target_node }.into())
    }

    /// Allocates one untargeted intent by preferring the best spread candidate in the ring.
    ///
    /// The queue order still defines the baseline spread behavior. Soft preferences are evaluated
    /// first, and when they tie the candidate closest to the front of the ring wins so repeated
    /// allocations continue to rotate naturally across the cluster.
    fn allocate_spread_intent(
        &self,
        candidates: &mut VecDeque<Candidate>,
        intent: &StartIntent,
        preference_inventory: &PlacementPreferenceInventory,
        active_workload_counts: &HashMap<Uuid, usize>,
    ) -> Result<(Candidate, ResourceAllocation), anyhow::Error> {
        if candidates.is_empty() {
            return Err(SchedulingError::InsufficientCapacityForBatch.into());
        }

        let preference_context = preference_context(intent);
        let mut best_index: Option<usize> = None;
        let mut best_node_id = Uuid::nil();
        let mut best_preference_counts = PlacementPreferenceCounts::default();
        let mut best_workload_count = 0usize;
        let mut best_ready_network_count = 0usize;
        let mut skipped_for_constraints = false;
        let mut skipped_for_networks = false;
        let mut skipped_for_runtime = false;
        let mut skipped_for_ports = false;
        let mut found_allowed_volume_node = false;

        for (idx, candidate) in candidates.iter().enumerate() {
            let node_id = candidate.node_id(self.local_node_id);

            if !intent.can_use_volumes_on(node_id) {
                continue;
            }
            found_allowed_volume_node = true;
            if !candidate.matches_placement(intent) {
                skipped_for_constraints = true;
                continue;
            }

            if !candidate.supports_runtime_requirements(intent) {
                skipped_for_runtime = true;
                continue;
            }

            if !candidate.can_host(&intent.networks) {
                skipped_for_networks = true;
                continue;
            }

            if !candidate.can_bind_ports(&intent.ports) {
                skipped_for_ports = true;
                continue;
            }

            if candidate.clone().allocate_intent(intent).is_none() {
                continue;
            }

            let preference_counts =
                candidate_preference_counts(preference_inventory, node_id, preference_context);
            let workload_count = active_workload_counts.get(&node_id).copied().unwrap_or(0);
            let ready_network_count = candidate.ready_network_count(&intent.networks);

            match best_index {
                None => {
                    best_index = Some(idx);
                    best_node_id = node_id;
                    best_preference_counts = preference_counts;
                    best_workload_count = workload_count;
                    best_ready_network_count = ready_network_count;
                }
                Some(current_best_index) => {
                    let preference_cmp = compare_placement_preference_counts(
                        intent.service_placement_preferences.as_slice(),
                        preference_counts,
                        best_preference_counts,
                    );
                    if prefers_spread_candidate(
                        preference_cmp,
                        SpreadCandidateTiebreakers {
                            workload_count,
                            ready_network_count,
                            ring_index: idx,
                            node_id,
                        },
                        SpreadCandidateTiebreakers {
                            workload_count: best_workload_count,
                            ready_network_count: best_ready_network_count,
                            ring_index: current_best_index,
                            node_id: best_node_id,
                        },
                    ) {
                        best_index = Some(idx);
                        best_node_id = node_id;
                        best_preference_counts = preference_counts;
                        best_workload_count = workload_count;
                        best_ready_network_count = ready_network_count;
                    }
                }
            }
        }

        let Some(best_index) = best_index else {
            if !found_allowed_volume_node {
                return Err(intent.volume_storage_error().into());
            } else if skipped_for_constraints {
                return Err(intent.placement_error().into());
            } else if skipped_for_runtime {
                return Err(intent.runtime_requirements_error().into());
            } else if skipped_for_networks {
                return Err(SchedulingError::NetworksBlocked {
                    networks: intent.networks.clone(),
                }
                .into());
            } else if skipped_for_ports {
                return Err(SchedulingError::HostPortsBlocked {
                    task: intent.name.clone(),
                }
                .into());
            } else {
                return Err(SchedulingError::InsufficientCapacityForBatch.into());
            }
        };

        let mut candidate = candidates
            .remove(best_index)
            .expect("selected spread candidate index should remain valid");
        let allocation = candidate
            .allocate_intent(intent)
            .expect("spread candidate should allocate after preflight");
        Ok((candidate, allocation))
    }

    /// Allocates one untargeted intent by preferring the tightest viable candidate.
    ///
    /// Soft preferences can still override the raw binpack score when operators explicitly ask
    /// for affinity or anti-affinity behavior.
    fn allocate_binpack_intent(
        &self,
        candidates: &mut VecDeque<Candidate>,
        intent: &StartIntent,
        preference_inventory: &PlacementPreferenceInventory,
    ) -> Result<(Candidate, ResourceAllocation), anyhow::Error> {
        if candidates.is_empty() {
            return Err(SchedulingError::InsufficientCapacityForBatch.into());
        }

        let preference_context = preference_context(intent);
        let mut best: Option<(usize, PlacementPreferenceCounts, BinpackScore, usize, Uuid)> = None;
        let mut skipped_for_constraints = false;
        let mut skipped_for_networks = false;
        let mut skipped_for_runtime = false;
        let mut skipped_for_ports = false;
        let mut found_allowed_volume_node = false;

        for (idx, candidate) in candidates.iter().enumerate() {
            let node_id = candidate.node_id(self.local_node_id);
            if !intent.can_use_volumes_on(node_id) {
                continue;
            }
            found_allowed_volume_node = true;
            if !candidate.matches_placement(intent) {
                skipped_for_constraints = true;
                continue;
            }

            if !candidate.supports_runtime_requirements(intent) {
                skipped_for_runtime = true;
                continue;
            }

            if !candidate.can_host(&intent.networks) {
                skipped_for_networks = true;
                continue;
            }

            if !candidate.can_bind_ports(&intent.ports) {
                skipped_for_ports = true;
                continue;
            }

            let Some(score) = candidate.binpack_score(intent) else {
                continue;
            };
            let preference_counts =
                candidate_preference_counts(preference_inventory, node_id, preference_context);
            let ready_network_count = candidate.ready_network_count(&intent.networks);
            match best {
                None => best = Some((idx, preference_counts, score, ready_network_count, node_id)),
                Some((
                    _,
                    best_preference_counts,
                    best_score,
                    best_ready_network_count,
                    best_node_id,
                )) => {
                    let preference_cmp = compare_placement_preference_counts(
                        intent.service_placement_preferences.as_slice(),
                        preference_counts,
                        best_preference_counts,
                    );
                    if prefers_binpack_candidate(
                        preference_cmp,
                        score,
                        best_score,
                        ready_network_count,
                        best_ready_network_count,
                        node_id,
                        best_node_id,
                    ) {
                        best = Some((idx, preference_counts, score, ready_network_count, node_id));
                    }
                }
            }
        }

        let Some((best_index, _, _, _, _)) = best else {
            if !found_allowed_volume_node {
                return Err(intent.volume_storage_error().into());
            } else if skipped_for_constraints {
                return Err(intent.placement_error().into());
            } else if skipped_for_runtime {
                return Err(intent.runtime_requirements_error().into());
            } else if skipped_for_networks {
                return Err(SchedulingError::NetworksBlocked {
                    networks: intent.networks.clone(),
                }
                .into());
            } else if skipped_for_ports {
                return Err(SchedulingError::HostPortsBlocked {
                    task: intent.name.clone(),
                }
                .into());
            } else {
                return Err(SchedulingError::InsufficientCapacityForBatch.into());
            }
        };

        let mut candidate = candidates
            .remove(best_index)
            .expect("selected candidate index should remain valid");
        let allocation = candidate
            .allocate_intent(intent)
            .expect("binpack candidate should allocate after scoring");
        Ok((candidate, allocation))
    }

    /// Records one completed candidate allocation into the assignment plan that will be persisted.
    fn push_assignment(
        &self,
        assignment: &mut Assignment,
        intent: &StartIntent,
        location: CandidateLocation,
        allocation: ResourceAllocation,
    ) {
        match location {
            CandidateLocation::Local => {
                assignment.local.push(BatchStartPlan {
                    resolved_execution: intent.resolved_execution.clone(),
                    sandbox_policy: intent.sandbox_policy.clone(),
                    execution_assignment: allocation.execution_assignment.clone(),
                    id: intent.id,
                    name: intent.name.clone(),
                    image: intent.image.clone(),
                    execution_platform: intent.execution_platform,
                    isolation_mode: intent.isolation_mode,
                    isolation_profile: intent.isolation_profile.clone(),
                    command: intent.command.clone(),
                    tty: intent.tty,
                    slots: allocation.slots,
                    requested_cpu_millis: intent.cpu_millis,
                    requested_memory_bytes: intent.memory_bytes,
                    requested_gpu: intent.gpu.clone(),
                    gpu_device_ids: Vec::new(),
                    instance_id: None,
                    created_at: Utc::now(),
                    index: intent.index,
                    preassigned: false,
                    restart_policy: intent.restart_policy.clone(),
                    termination_grace_period_secs: intent.termination_grace_period_secs,
                    pre_stop_command: intent.pre_stop_command.clone(),
                    liveness: intent.liveness.clone(),
                    env: intent.env.clone(),
                    registry_auth: intent.registry_auth.clone(),
                    secret_files: intent.secret_files.clone(),
                    volumes: intent.volumes.clone(),
                    networks: intent.networks.clone(),
                    ports: intent.ports.clone(),
                    owner: intent.owner.clone(),
                    dependency_requirements: intent.dependency_requirements.clone(),
                });
            }
            CandidateLocation::Remote { peer_id } => {
                assignment.remote.push(RemoteStartPlan {
                    resolved_execution: intent.resolved_execution.clone(),
                    sandbox_policy: intent.sandbox_policy.clone(),
                    execution_assignment: allocation.execution_assignment.clone(),
                    index: intent.index,
                    id: intent.id,
                    name: intent.name.clone(),
                    image: intent.image.clone(),
                    execution_platform: intent.execution_platform,
                    isolation_mode: intent.isolation_mode,
                    isolation_profile: intent.isolation_profile.clone(),
                    command: intent.command.clone(),
                    tty: intent.tty,
                    cpu_millis: intent.cpu_millis,
                    memory_bytes: intent.memory_bytes,
                    gpu: intent.gpu.clone(),
                    peer_id,
                    restart_policy: intent.restart_policy.clone(),
                    termination_grace_period_secs: intent.termination_grace_period_secs,
                    pre_stop_command: intent.pre_stop_command.clone(),
                    liveness: intent.liveness.clone(),
                    env: intent.env.clone(),
                    registry_auth: intent.registry_auth.clone(),
                    secret_files: intent.secret_files.clone(),
                    volumes: intent.volumes.clone(),
                    networks: intent.networks.clone(),
                    ports: intent.ports.clone(),
                    owner: intent.owner.clone(),
                    dependency_requirements: intent.dependency_requirements.clone(),
                });
            }
        }
    }

    /// Allocates the remaining intents using each intent's configured placement strategy.
    fn allocate_remaining(
        &self,
        assignment: &mut Assignment,
        mut candidates: VecDeque<Candidate>,
        mut intents: Vec<&StartIntent>,
        preference_inventory: &mut PlacementPreferenceInventory,
        active_workload_counts: &mut HashMap<Uuid, usize>,
        health_snapshot: &HashMap<Uuid, HealthStatus>,
    ) -> Result<(), anyhow::Error> {
        let needs_gpus = intents.iter().any(|intent| !intent.gpu.is_empty());
        if needs_gpus {
            intents.sort_by_cached_key(|intent| {
                let inventories = candidates
                    .iter()
                    .filter_map(|candidate| candidate.eligible_gpus(intent));
                gpu_priority(intent.execution_platform, &intent.gpu, inventories)
            });
        }

        let mut exhausted_local = None;
        for intent in intents {
            let (candidate, allocation) = if let Some(target_node) = intent.target_node {
                self.allocate_targeted_intent(
                    &mut candidates,
                    intent,
                    target_node,
                    health_snapshot,
                )?
            } else {
                match intent.placement.strategy {
                    PlacementStrategy::Spread => self.allocate_spread_intent(
                        &mut candidates,
                        intent,
                        preference_inventory,
                        active_workload_counts,
                    )?,
                    PlacementStrategy::Binpack => {
                        self.allocate_binpack_intent(&mut candidates, intent, preference_inventory)?
                    }
                }
            };
            let assigned_node_id = candidate.node_id(self.local_node_id);
            if let Some(owner) = intent
                .owner
                .as_ref()
                .and_then(WorkloadOwner::as_service_replica)
            {
                preference_inventory.record_service_replica(
                    assigned_node_id,
                    &owner.service_name,
                    &owner.template,
                );
            }
            *active_workload_counts.entry(assigned_node_id).or_insert(0) += 1;
            self.push_assignment(assignment, intent, candidate.location, allocation);

            if !candidate.is_empty() {
                candidates.push_back(candidate);
            } else if needs_gpus && matches!(candidate.location, CandidateLocation::Local) {
                exhausted_local = Some(candidate);
            }
        }

        if !needs_gpus {
            return Ok(());
        }

        // A later request can change earlier choices on the same node.
        // Finalize IDs before restoring the caller's task order.
        let local = exhausted_local
            .into_iter()
            .chain(candidates)
            .find(|candidate| matches!(candidate.location, CandidateLocation::Local));
        if let Some(local) = local {
            let mut bindings = local.gpu_devices.into_bindings().into_iter();
            for plan in &mut assignment.local {
                if !plan.preassigned && !plan.requested_gpu.is_empty() {
                    plan.gpu_device_ids = bindings
                        .next()
                        .ok_or_else(|| anyhow!("missing GPU allocation for task {}", plan.id))?;
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Candidate, CandidateCapacity, HostPortKey, StartIntent, WorkloadDemand,
        build_public_host_ports, capacity_covers_workload, digest_can_host_intent,
        host_ports_available,
    };
    use crate::gpu::{GpuInventory, GpuPools};
    use crate::runtime::types::RuntimeSupportProfile;
    use crate::scheduler::digest::SchedulerDigestValue;
    use crate::scheduler::placement::PlacementNode;
    use crate::services::types::{
        ServicePortProtocol, ServiceSpecValue, TaskTemplateNetworkRequirement,
        TaskTemplateSpecValue,
    };
    use crate::workload::model::{ExecutionPlatform, IsolationMode};
    use crate::workload::types::{ExecutionSpec, WorkloadPortBinding, WorkloadPortProtocol};
    use mantissa_client::gpu::GpuRequest;
    use std::collections::HashSet;
    use std::sync::Arc;
    use uuid::Uuid;

    /// Digest hostability checks should enforce network specs and GPU runtime readiness.
    #[test]
    fn digest_hostability_honors_network_specs_and_gpu_runtime() {
        let required_network = Uuid::new_v4();
        let intent = StartIntent {
            resolved_execution: None,
            sandbox_policy: None,
            execution_assignment: None,
            index: 0,
            id: Uuid::new_v4(),
            name: "gpu-task".into(),
            image: "img".into(),
            command: Vec::new(),
            tty: false,
            cpu_millis: 500,
            memory_bytes: 256 * 1_024 * 1_024,
            gpu: GpuRequest::count(1),
            gpu_device_ids: Vec::new(),
            execution_platform: ExecutionPlatform::Oci,
            isolation_mode: IsolationMode::Standard,
            isolation_profile: None,
            required_runtime_features: Vec::new(),
            preassigned_slots: Vec::new(),
            restart_policy: None,
            termination_grace_period_secs: None,
            pre_stop_command: None,
            liveness: None,
            env: Vec::new(),
            registry_auth: None,
            secret_files: Vec::new(),
            volumes: Vec::new(),
            networks: vec![required_network],
            ports: Vec::new(),
            placement: Default::default(),
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
            allowed_volume_nodes: None,
        };
        let digest = SchedulerDigestValue {
            node_id: Uuid::new_v4(),
            snapshot_version: 3,
            updated_at_unix_ms: 10,
            free_slot_count: 2,
            free_cpu_millis: 1_000,
            free_memory_bytes: 512 * 1_024 * 1_024,
            largest_free_slot_cpu_millis: 500,
            largest_free_slot_memory_bytes: 256 * 1_024 * 1_024,
            gpu_capacity: vec![crate::gpu::GpuCapacity {
                platform: crate::workload::model::ExecutionPlatform::Oci,
                capabilities: Default::default(),
                count: 1,
            }],
            gpu_runtime_ready: false,
        };

        assert!(!digest_can_host_intent(
            digest.node_id,
            &digest,
            &Default::default(),
            &Default::default(),
            &RuntimeSupportProfile::default(),
            &intent
        ));

        let mut schedulable_networks = std::collections::HashSet::new();
        schedulable_networks.insert(required_network);

        assert!(!digest_can_host_intent(
            digest.node_id,
            &digest,
            &Default::default(),
            &schedulable_networks,
            &RuntimeSupportProfile::default(),
            &intent
        ));

        let mut gpu_ready_digest = digest.clone();
        gpu_ready_digest.gpu_runtime_ready = true;
        assert!(digest_can_host_intent(
            gpu_ready_digest.node_id,
            &gpu_ready_digest,
            &Default::default(),
            &schedulable_networks,
            &RuntimeSupportProfile::default(),
            &intent
        ));

        let mut vfio_digest = digest.clone();
        vfio_digest.free_memory_bytes = 2 << 30;
        vfio_digest.largest_free_slot_memory_bytes = 2 << 30;
        vfio_digest.gpu_capacity[0].platform = ExecutionPlatform::MicroVm;
        let mut vm = intent.clone();
        vm.execution_platform = ExecutionPlatform::MicroVm;
        vm.required_runtime_features = vec!["gpu".into()];
        let support = RuntimeSupportProfile::from_firecracker_contracts(
            crate::config::MicrovmRuntimeConfig::default().overhead,
            ["gpu"],
            false,
        );
        let can_host = |capacity: &SchedulerDigestValue| {
            digest_can_host_intent(
                capacity.node_id,
                capacity,
                &Default::default(),
                &schedulable_networks,
                &support,
                &vm,
            )
        };

        assert!(
            can_host(&vfio_digest),
            "VFIO must not require NVIDIA tooling"
        );
        assert!(
            !can_host(&gpu_ready_digest),
            "Docker capacity cannot supply a VM"
        );

        let mut volume_intent = intent.clone();
        volume_intent.allowed_volume_nodes = Some(HashSet::from([Uuid::new_v4()]));
        assert!(!digest_can_host_intent(
            gpu_ready_digest.node_id,
            &gpu_ready_digest,
            &Default::default(),
            &schedulable_networks,
            &RuntimeSupportProfile::default(),
            &volume_intent
        ));
        volume_intent.allowed_volume_nodes = Some(HashSet::from([gpu_ready_digest.node_id]));
        assert!(digest_can_host_intent(
            gpu_ready_digest.node_id,
            &gpu_ready_digest,
            &Default::default(),
            &schedulable_networks,
            &RuntimeSupportProfile::default(),
            &volume_intent
        ));
    }

    /// Digest hostability checks should also reject candidates whose runtime profile is incompatible.
    #[test]
    fn digest_hostability_honors_runtime_support_profile() {
        let intent = StartIntent {
            resolved_execution: None,
            sandbox_policy: None,
            execution_assignment: None,
            index: 0,
            id: Uuid::new_v4(),
            name: "microvm-task".into(),
            image: "img".into(),
            command: Vec::new(),
            tty: false,
            cpu_millis: 250,
            memory_bytes: 128 * 1_024 * 1_024,
            gpu: Default::default(),
            gpu_device_ids: Vec::new(),
            execution_platform: ExecutionPlatform::MicroVm,
            isolation_mode: IsolationMode::Sandboxed,
            isolation_profile: Some("vm-default".into()),
            required_runtime_features: vec!["exec".into()],
            preassigned_slots: Vec::new(),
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
            owner: None,
            dependency_requirements: Vec::new(),
            service_placement_preferences: Vec::new(),
            target_node: None,
            allowed_volume_nodes: None,
        };
        let digest = SchedulerDigestValue {
            node_id: Uuid::new_v4(),
            snapshot_version: 1,
            updated_at_unix_ms: 5,
            free_slot_count: 1,
            free_cpu_millis: 500,
            free_memory_bytes: 512 * 1_024 * 1_024,
            largest_free_slot_cpu_millis: 500,
            largest_free_slot_memory_bytes: 512 * 1_024 * 1_024,
            gpu_capacity: Vec::new(),
            gpu_runtime_ready: true,
        };
        let incompatible = RuntimeSupportProfile::new(
            [ExecutionPlatform::Oci],
            [IsolationMode::Standard],
            Vec::<String>::new(),
            Vec::<String>::new(),
        );
        let mut compatible = RuntimeSupportProfile::from_exact_contracts(
            [crate::runtime::types::RuntimeSupportContract::new(
                ExecutionPlatform::MicroVm,
                IsolationMode::Sandboxed,
                Some("vm-default"),
            )],
            ["exec"],
        );
        compatible.contracts[0].overhead = crate::runtime::resources::RuntimeOverhead {
            generation: 1,
            max_vcpus: 32,
            ..Default::default()
        };

        assert!(!digest_can_host_intent(
            digest.node_id,
            &digest,
            &Default::default(),
            &HashSet::new(),
            &incompatible,
            &intent
        ));
        assert!(digest_can_host_intent(
            digest.node_id,
            &digest,
            &Default::default(),
            &HashSet::new(),
            &compatible,
            &intent
        ));

        compatible.contracts[0].overhead.cpu_millis = 300;

        assert!(!digest_can_host_intent(
            digest.node_id,
            &digest,
            &Default::default(),
            &HashSet::new(),
            &compatible,
            &intent
        ));

        let mut saved = intent.clone();
        saved.execution_assignment = saved.assignment_for(&compatible);
        let demand = WorkloadDemand::from_intents(&[&saved]);

        assert_eq!(demand.cpu_millis, 550);
        assert_eq!(saved.cpu_millis, 250);
    }

    /// Local allocation must ignore Docker GPUs even if their IDs come first.
    #[test]
    fn firecracker_gpu_placement_consumes_only_vfio_devices() {
        let vfio = "vfio:0000:02:00.0";
        let docker = "GPU-docker";
        let slots = [1, 2].map(|slot_id| super::SlotChoice {
            slot_id,
            capacity: super::SlotCapacity::new(500, 512 << 20),
        });
        let capabilities = Default::default();
        let devices = GpuInventory::local(
            [docker, vfio]
                .into_iter()
                .map(|id| (id, &capabilities, id.to_owned())),
        );
        let mut candidate = Candidate::new_local(
            PlacementNode::default(),
            slots.into(),
            devices,
            Default::default(),
            Default::default(),
            Vec::new(),
            RuntimeSupportProfile::default(),
        )
        .expect("mixed GPU inventory");

        candidate
            .allocate_resources(
                250,
                128 << 20,
                &GpuRequest::count(1),
                ExecutionPlatform::MicroVm,
            )
            .expect("one free VFIO GPU");
        assert!(
            candidate
                .allocate_resources(
                    250,
                    128 << 20,
                    &GpuRequest::count(1),
                    ExecutionPlatform::MicroVm
                )
                .is_none()
        );

        candidate
            .allocate_resources(
                250,
                128 << 20,
                &GpuRequest::count(1),
                ExecutionPlatform::Oci,
            )
            .expect("the container GPU remains free");

        let bindings = candidate.gpu_devices.into_bindings();
        assert_eq!(bindings, [[vfio], [docker]]);
    }

    /// Aggregate stop conditions should require slots, CPU, memory, and GPUs to be covered.
    #[test]
    fn capacity_covers_workload_requires_all_resource_dimensions() {
        let demand = WorkloadDemand {
            task_count: 2,
            cpu_millis: 1_000,
            memory_bytes: 512 * 1_024 * 1_024,
            gpus: GpuPools { oci: 0, microvm: 1 },
        };
        let incomplete = CandidateCapacity {
            free_slot_count: 2,
            free_cpu_millis: 1_000,
            free_memory_bytes: 512 * 1_024 * 1_024,
            free_gpus: GpuPools { oci: 1, microvm: 0 },
        };
        let complete = CandidateCapacity {
            free_gpus: GpuPools { oci: 0, microvm: 1 },
            ..incomplete
        };

        assert!(!capacity_covers_workload(incomplete, demand));
        assert!(capacity_covers_workload(complete, demand));
    }

    /// Host port availability should treat wildcard binds as conflicts with specific IP binds.
    #[test]
    fn host_port_availability_rejects_wildcard_conflicts() {
        let occupied = vec![HostPortKey {
            host_ip: "0.0.0.0".parse().expect("valid ip"),
            host_port: 18080,
            protocol: WorkloadPortProtocol::Tcp,
        }];
        let requested = vec![WorkloadPortBinding {
            name: "http".to_string(),
            target_port: 8080,
            host_port: 18080,
            host_ip: "127.0.0.1".to_string(),
            protocol: WorkloadPortProtocol::Tcp,
        }];

        assert!(!host_ports_available(&occupied, &requested));
    }

    /// Public NodePort reservations should block matching static workload host ports.
    #[test]
    fn public_host_ports_block_static_host_port_requests() {
        let service = ServiceSpecValue::new(
            Uuid::new_v4(),
            "demo",
            "demo",
            vec![TaskTemplateSpecValue {
                name: "api".to_string(),
                execution_platform: Default::default(),
                isolation_mode: Default::default(),
                isolation_profile: None,
                execution: ExecutionSpec {
                    resolved_execution: None,
                    sandbox_policy: None,
                    image: "ghcr.io/demo/api:latest".to_string(),
                    command: Vec::new(),
                    tty: false,
                    cpu_millis: 100,
                    memory_bytes: 64 * 1_024 * 1_024,
                    gpu: Default::default(),
                    restart_policy: None,
                    termination_grace_period_secs: None,
                    pre_stop_command: None,
                    liveness: None,
                    env: Vec::new(),
                    registry_auth: None,
                    secret_files: Vec::new(),
                    volumes: Vec::new(),
                    networks: vec![TaskTemplateNetworkRequirement::new(
                        "default",
                        Uuid::new_v4(),
                    )],
                    ports: Vec::new(),
                    placement: Default::default(),
                },
                depends_on: Vec::new(),
                replicas: 1,
                readiness: None,
                public_port: Some(18080),
                public_protocol: Some(ServicePortProtocol::TcpUdp),
                public_source_cidrs: Vec::new(),
                public_ingress: Default::default(),
                placement_preferences: Vec::new(),
                autoscale: None,
            }],
            Vec::new(),
        );
        let occupied = build_public_host_ports(&[service]);
        let requested = vec![WorkloadPortBinding {
            name: "http".to_string(),
            target_port: 8080,
            host_port: 18080,
            host_ip: "127.0.0.1".to_string(),
            protocol: WorkloadPortProtocol::Tcp,
        }];

        assert!(!host_ports_available(&occupied, &requested));
    }

    /// Remote digest candidates should consume aggregate advisory capacity as placements are assigned.
    #[test]
    fn remote_digest_candidate_tracks_aggregate_capacity() {
        let peer_id = Uuid::new_v4();
        let mut candidate = Candidate::new_remote(
            peer_id,
            PlacementNode::default(),
            SchedulerDigestValue {
                node_id: peer_id,
                snapshot_version: 4,
                updated_at_unix_ms: 11,
                free_slot_count: 3,
                free_cpu_millis: 1_500,
                free_memory_bytes: 1536 * 1_024 * 1_024,
                largest_free_slot_cpu_millis: 750,
                largest_free_slot_memory_bytes: 768 * 1_024 * 1_024,
                gpu_capacity: vec![crate::gpu::GpuCapacity {
                    platform: ExecutionPlatform::Oci,
                    capabilities: crate::gpu::GpuCapabilities {
                        model: "NVIDIA H100".into(),
                        ..Default::default()
                    },
                    count: 1,
                }],
                gpu_runtime_ready: true,
            },
            Arc::new(HashSet::new()),
            HashSet::new(),
            Vec::new(),
            RuntimeSupportProfile::default(),
        )
        .expect("remote candidate");

        let mut request = GpuRequest::count(1);
        request.model = "A100".into();
        let mismatch =
            candidate.allocate_resources(500, 512 << 20, &request, ExecutionPlatform::Oci);
        assert!(
            mismatch.is_none(),
            "a free H100 cannot satisfy an A100 request"
        );

        request.model = "H100".into();
        let allocation = candidate
            .allocate_resources(500, 512 << 20, &request, ExecutionPlatform::Oci)
            .expect("the failed match must leave all resources available");
        assert!(allocation.slots.is_empty());

        let remaining = candidate.capacity();
        assert_eq!(remaining.free_slot_count, 2);
        assert_eq!(remaining.free_cpu_millis, 1_000);
        assert_eq!(remaining.free_memory_bytes, 1024 * 1_024 * 1_024);
        assert_eq!(remaining.free_gpus.oci, 0);
    }

    /// Remote digest candidates should reject requests whose minimum slot count already exceeds the digest.
    #[test]
    fn remote_digest_candidate_rejects_impossible_slot_lower_bound() {
        let peer_id = Uuid::new_v4();
        let mut candidate = Candidate::new_remote(
            peer_id,
            PlacementNode::default(),
            SchedulerDigestValue {
                node_id: peer_id,
                snapshot_version: 2,
                updated_at_unix_ms: 9,
                free_slot_count: 1,
                free_cpu_millis: 1_000,
                free_memory_bytes: 1024 * 1_024 * 1_024,
                largest_free_slot_cpu_millis: 500,
                largest_free_slot_memory_bytes: 1024 * 1_024 * 1_024,
                gpu_capacity: Vec::new(),
                gpu_runtime_ready: true,
            },
            Arc::new(HashSet::new()),
            HashSet::new(),
            Vec::new(),
            RuntimeSupportProfile::default(),
        )
        .expect("remote candidate");

        assert!(
            candidate
                .allocate_resources(
                    900,
                    128 * 1_024 * 1_024,
                    &GpuRequest::count(0),
                    ExecutionPlatform::Oci
                )
                .is_none()
        );
    }
}
