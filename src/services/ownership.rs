use crate::runtime::support::RuntimeSupportProfile;
use crate::scheduler::placement::{
    PlacementNode, PlacementPreferenceCounts, PlacementPreferenceInventory, PlacementStrategy,
    ServicePlacementPreference, compare_placement_preference_counts,
};
use crate::services::types::{ServiceSpecValue, TaskTemplateSpecValue};
use anyhow::anyhow;
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Unique identifier for a service replica slot used to coordinate per-slot reconciliation.
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(super) struct SlotKey {
    service_id: Uuid,
    template: String,
    replica: u16,
}

/// Active service slots and free GPU capacity from the current scheduler view.
#[derive(Default)]
pub(super) struct ServicePlacementInventory {
    pub(super) preferences: PlacementPreferenceInventory,
    pub(super) free_gpus: HashMap<Uuid, crate::gpu::GpuInventory<()>>,
    pub(super) running_slots: HashMap<SlotKey, Uuid>,
}

/// Associates placement labels and architecture with the runtime contracts on the same node.
pub(super) struct ServicePlacementNode {
    pub(super) placement: PlacementNode,
    pub(super) runtime_support: RuntimeSupportProfile,
}

impl ServicePlacementNode {
    /// Requires one runtime to provide all features and run the accepted image for this node.
    fn can_host(&self, template: &TaskTemplateSpecValue, features: &[String]) -> bool {
        template.placement().matches(&self.placement)
            && self.runtime_support.supports_requirements(
                template.execution_platform,
                template.isolation_mode,
                template.isolation_profile.as_deref(),
                features,
            )
            && template
                .resolved_execution
                .as_ref()
                .is_none_or(|execution| execution.platform(&self.placement.platform_arch).is_ok())
    }
}

impl SlotKey {
    /// Builds a slot key from a service and replica identity for local tracking.
    pub(super) fn new(service_id: Uuid, template: &str, replica: u16) -> Self {
        Self {
            service_id,
            template: template.to_string(),
            replica,
        }
    }
}

/// Desired service slot projection used by reconciliation loops.
#[derive(Clone, Debug)]
pub(super) struct ReplicaSlot {
    pub(super) template: TaskTemplateSpecValue,
    pub(super) replica: u16,
    pub(super) replica_id: Option<Uuid>,
}

/// A bounded group of nodes whose tasks will be batched together.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct ServiceDeploymentGroup {
    /// Nodes grouped before their tasks are divided into bounded requests.
    pub(super) target_node_ids: Vec<Uuid>,
}

/// Stores the nodes allowed to coordinate one deployment.
///
/// Coordinator selection runs once per final task batch, but the eligible nodes
/// do not change between batches. This type builds the membership set only once.
pub(super) struct DeploymentCoordinatorSelector<'a> {
    /// Nodes currently allowed to send start requests for this deployment.
    eligible_nodes: &'a [Uuid],
    /// Set used to quickly test whether a node may coordinate.
    eligible_node_ids: HashSet<Uuid>,
}

impl<'a> DeploymentCoordinatorSelector<'a> {
    /// Builds the membership lookup shared by all task batches in one launch.
    pub(super) fn new(eligible_nodes: &'a [Uuid]) -> Self {
        Self {
            eligible_nodes,
            eligible_node_ids: eligible_nodes.iter().copied().collect(),
        }
    }

    /// Chooses the coordinator for one task batch.
    ///
    /// It first considers eligible nodes in `target_node_ids`. Such a coordinator
    /// can start its own tasks locally. If that list has no eligible node, the
    /// method chooses from all eligible nodes.
    pub(super) fn select(
        &self,
        service_id: Uuid,
        service_epoch: u64,
        batch_index: usize,
        target_node_ids: &[Uuid],
    ) -> Option<Uuid> {
        select_highest_scoring_coordinator(
            service_id,
            service_epoch,
            batch_index,
            target_node_ids
                .iter()
                .copied()
                .filter(|node_id| self.eligible_node_ids.contains(node_id)),
        )
        .or_else(|| {
            select_highest_scoring_coordinator(
                service_id,
                service_epoch,
                batch_index,
                self.eligible_nodes.iter().copied(),
            )
        })
    }
}

/// Expands the service spec into an ordered list of desired replica slots.
pub(super) fn build_replica_slots(spec: &ServiceSpecValue) -> Vec<ReplicaSlot> {
    let mut slots = Vec::new();
    let mut cursor = 0usize;

    for template in &spec.task_templates {
        for replica in 1..=template.replicas {
            let replica_id = spec.assigned_replica_id(cursor);
            slots.push(ReplicaSlot {
                template: template.clone(),
                replica,
                replica_id,
            });
            cursor += 1;
        }
    }

    slots
}

/// Computes deterministic target nodes for every replica slot using the default spread strategy.
#[cfg(test)]
pub(super) fn compute_slot_targets(
    service_id: Uuid,
    task_templates: &[TaskTemplateSpecValue],
    eligible_nodes: &[Uuid],
) -> HashMap<SlotKey, Uuid> {
    compute_slot_targets_with_placement(
        service_id,
        "service",
        task_templates,
        eligible_nodes,
        &[],
        &ServicePlacementInventory::default(),
        ServiceLocality::default(),
    )
    .unwrap_or_default()
}

/// A template index in the service manifest and its one-based replica number.
type Replica = (usize, u16);

/// A bound volume fixes a node for the entire template. A bridge dependency
/// only requires the linked replicas to share a node.
#[derive(Default)]
pub(super) struct ServiceLocality {
    pub(super) volume_nodes: HashMap<usize, Uuid>,
    bridge_peers: HashMap<Replica, Vec<Replica>>,
}

impl ServiceLocality {
    /// Record both directions so either replica can determine the shared target.
    pub(super) fn link(&mut self, left: Replica, right: Replica) {
        self.bridge_peers.entry(left).or_default().push(right);
        self.bridge_peers.entry(right).or_default().push(left);
    }

    /// Follow bridge links in both directions. Removing each replica's links
    /// on the first visit avoids counting shared dependencies more than once.
    fn collect_group(
        &mut self,
        index: usize,
        key: SlotKey,
        templates: &[TaskTemplateSpecValue],
        group: &mut Vec<(usize, SlotKey)>,
    ) {
        let first = (index, key.replica);
        let service_id = key.service_id;
        group.clear();
        group.push((index, key));

        let Some(mut pending) = self.bridge_peers.remove(&first) else {
            return;
        };

        while let Some((peer, replica)) = pending.pop() {
            if let Some(neighbors) = self.bridge_peers.remove(&(peer, replica)) {
                let key = SlotKey::new(service_id, &templates[peer].name, replica);
                group.push((peer, key));
                pending.extend(neighbors);
            }
        }
    }
}

/// Find nodes that meet the template's placement, runtime and image requirements.
fn template_candidates(
    template: &TaskTemplateSpecValue,
    eligible: &HashSet<Uuid>,
    nodes: &[ServicePlacementNode],
) -> anyhow::Result<HashSet<Uuid>> {
    if nodes.is_empty() || eligible.is_empty() {
        return Ok(eligible.clone());
    }

    let features = template.execution.required_runtime_features();
    let candidates: HashSet<_> = nodes
        .iter()
        .filter(|node| {
            eligible.contains(&node.placement.node_id) && node.can_host(template, &features)
        })
        .map(|node| node.placement.node_id)
        .collect();

    // A missing runtime may become available on retry. Only reject a placement
    // policy that rules out every eligible node.
    if candidates.is_empty()
        && template.replicas > 0
        && !nodes.iter().any(|node| {
            eligible.contains(&node.placement.node_id)
                && template.placement().matches(&node.placement)
        })
    {
        return Err(anyhow!(
            "task template '{}' placement constraints exclude every eligible node",
            template.name
        ));
    }

    Ok(candidates)
}

/// Plan groups with a running bridge peer before flexible GPU requests. A
/// live peer fixes the shared node even when that peer does not use a GPU.
fn running_bridge_replicas(
    locality: &ServiceLocality,
    service_id: Uuid,
    templates: &[TaskTemplateSpecValue],
    inventory: &ServicePlacementInventory,
) -> Vec<Replica> {
    if inventory.running_slots.is_empty() {
        return Vec::new();
    }

    let mut running: Vec<_> = locality
        .bridge_peers
        .keys()
        .copied()
        .filter(|&(index, replica)| {
            let key = SlotKey::new(service_id, &templates[index].name, replica);
            inventory.running_slots.contains_key(&key)
        })
        .collect();

    running.sort_unstable_by_key(|&(index, replica)| (&templates[index].name, replica));
    running
}

/// Resolve the node required by local volumes and running replicas. Only new
/// replicas need cards from the free capacity in the scheduler digest.
fn group_requirements<'a>(
    group: &[(usize, SlotKey)],
    templates: &'a [TaskTemplateSpecValue],
    candidates: &[HashSet<Uuid>],
    locality: &ServiceLocality,
    inventory: &ServicePlacementInventory,
    gpu_requests: &mut Vec<&'a TaskTemplateSpecValue>,
) -> anyhow::Result<Option<Uuid>> {
    let mut required_node = None;
    gpu_requests.clear();

    for (index, key) in group {
        let template = &templates[*index];
        let running = inventory
            .running_slots
            .get(key)
            .copied()
            .filter(|_| group.len() > 1 || !template.gpu.is_empty())
            .filter(|node| candidates[*index].contains(node));
        let bound = locality.volume_nodes.get(index).copied();

        for node in bound.into_iter().chain(running) {
            if let Some(other) = required_node
                && node != other
            {
                return Err(anyhow!(
                    "template '{}' replica {} cannot be co-located because local volumes or running replicas require both {other} and {node}",
                    template.name,
                    key.replica
                ));
            }

            required_node = Some(node);
        }

        if running.is_none() && !template.gpu.is_empty() {
            gpu_requests.push(template);
        }
    }

    Ok(required_node)
}

/// Check the combined GPU demand of replicas that must share one worker.
/// A failed trial must leave every card available to other candidates.
fn can_supply_group(
    free_gpus: &HashMap<Uuid, crate::gpu::GpuInventory<()>>,
    node: &Uuid,
    requests: &[&TaskTemplateSpecValue],
) -> bool {
    if requests.is_empty() {
        return true;
    }

    let Some(gpus) = free_gpus.get(node) else {
        return false;
    };

    if let [template] = requests {
        return gpus.can_supply(template.execution_platform, &template.gpu);
    }

    let mut trial = gpus.clone();
    requests
        .iter()
        .all(|template| trial.allocate(template.execution_platform, &template.gpu))
}

/// Choose targets in a stable order so every coordinator accounts for GPUs
/// on the same nodes, including replicas that must share a local bridge.
pub(super) fn compute_slot_targets_with_placement(
    service_id: Uuid,
    service_name: &str,
    task_templates: &[TaskTemplateSpecValue],
    eligible_nodes: &[Uuid],
    placement_nodes: &[ServicePlacementNode],
    inventory: &ServicePlacementInventory,
    mut locality: ServiceLocality,
) -> anyhow::Result<HashMap<SlotKey, Uuid>> {
    let eligible_node_ids: HashSet<Uuid> = eligible_nodes.iter().copied().collect();
    let total_replicas: usize = task_templates
        .iter()
        .map(|template| template.replicas as usize)
        .sum();
    let service_max = max_replicas_per_node(total_replicas, eligible_nodes.len());

    // Every replica of a template starts with the same eligible nodes.
    // Count GPU choices and sort once per template.
    let mut candidates = Vec::with_capacity(task_templates.len());
    let mut order = Vec::with_capacity(task_templates.len());
    for (index, template) in task_templates.iter().enumerate() {
        let nodes = template_candidates(template, &eligible_node_ids, placement_nodes)?;
        let inventories = nodes
            .iter()
            .filter_map(|node| inventory.free_gpus.get(node));
        let priority =
            crate::gpu::gpu_priority(template.execution_platform, &template.gpu, inventories);
        let pinned = locality.volume_nodes.contains_key(&index);

        // Round-robin links always include the first replica of both templates.
        let linked = locality.bridge_peers.contains_key(&(index, 1));
        let rank = (!pinned, priority, !linked, &template.name);
        order.push((rank, index));
        candidates.push(nodes);
    }

    // A flexible replica must not spend the only GPU a volume-bound replica
    // can use. The first member of each bridge group places the entire group.
    order.sort_unstable();
    let slots = order.into_iter().flat_map(|(_, index)| {
        (1..=task_templates[index].replicas).map(move |replica| (index, replica))
    });
    let running = running_bridge_replicas(&locality, service_id, task_templates, inventory);

    let mut targets = HashMap::new();
    let mut total_counts = HashMap::new();
    let mut template_counts = HashMap::new();
    let mut preferences = inventory.preferences.clone();
    let mut free_gpus = inventory.free_gpus.clone();
    let mut group = Vec::new();
    let mut gpu_requests = Vec::new();

    for (index, replica) in running.into_iter().chain(slots) {
        let template = &task_templates[index];
        let key = SlotKey::new(service_id, &template.name, replica);
        if targets.contains_key(&key) {
            continue;
        }

        locality.collect_group(index, key, task_templates, &mut group);
        let required = group_requirements(
            &group,
            task_templates,
            &candidates,
            &locality,
            inventory,
            &mut gpu_requests,
        )?;

        // The first template supplies the candidate list. Each bridge peer
        // must also support its own runtime, image and placement policy there.
        let fits_group = |node: &Uuid| {
            group[1..]
                .iter()
                .all(|(member, _)| candidates[*member].contains(node))
                && can_supply_group(&free_gpus, node, &gpu_requests)
        };

        let node_id = if let Some(node) = required {
            // Keep a bound volume's offline node so reconciliation can
            // report the blocked volume instead of attempting relocation.
            if group.len() == 1 && !eligible_node_ids.contains(&node) {
                targets.insert(SlotKey::new(service_id, &template.name, replica), node);
                continue;
            }

            if !candidates[index].contains(&node) || !fits_group(&node) {
                if group.len() == 1 {
                    return Err(anyhow!(
                        "service '{service_name}' template '{}' replica {replica} cannot run on its volume node {node} with the requested resources",
                        template.name
                    ));
                }
                return Err(anyhow!(
                    "service '{service_name}' template '{}' replica {replica} cannot be co-located with its bridge dependencies on required node {node}",
                    template.name
                ));
            }
            node
        } else {
            let context = SlotTargetingContext {
                service_id,
                service_name,
                template_name: &template.name,
                replica,
                preferences: template.placement_preferences(),
                total_counts: &total_counts,
                template_counts: &template_counts,
                preference_inventory: &preferences,
            };
            let limits = SpreadLimits {
                service_max,
                template_cap: max_replicas_per_node(
                    template.replicas as usize,
                    eligible_nodes.len(),
                ),
            };
            let available = candidates[index].iter().copied().filter(fits_group);
            let Some(node) =
                choose_slot_target(&context, template.placement().strategy, available, limits)
            else {
                if group.len() == 1 {
                    continue;
                }

                return Err(anyhow!(
                    "service '{service_name}' template '{}' replica {replica} cannot be co-located with its bridge dependencies on any eligible node",
                    template.name
                ));
            };
            node
        };

        for request in &gpu_requests {
            let allocated = free_gpus
                .get_mut(&node_id)
                .is_some_and(|gpus| gpus.allocate(request.execution_platform, &request.gpu));
            anyhow::ensure!(allocated, "GPU capacity changed during service placement");
        }

        *total_counts.entry(node_id).or_insert(0) += group.len();
        for (member, key) in group.drain(..) {
            let name = task_templates[member].name.as_str();
            *template_counts.entry((node_id, name)).or_insert(0) += 1;
            preferences.record_service_replica(node_id, service_name, name);
            targets.insert(key, node_id);
        }
    }

    Ok(targets)
}

/// Chooses one deterministic target node for a slot using the template's ranking strategy.
fn choose_slot_target(
    context: &SlotTargetingContext<'_>,
    strategy: PlacementStrategy,
    candidates: impl Iterator<Item = Uuid>,
    spread_limits: SpreadLimits,
) -> Option<Uuid> {
    match strategy {
        PlacementStrategy::Spread => choose_spread_slot_target(context, candidates, spread_limits),
        PlacementStrategy::Binpack => choose_binpack_slot_target(context, candidates),
    }
}

/// Ranked metadata snapshot for one candidate node while choosing a service replica slot.
#[derive(Clone, Copy, Debug)]
struct SlotTargetCandidate {
    node_id: Uuid,
    rendezvous_score: u128,
    total_count: usize,
    template_count: usize,
    preference_counts: PlacementPreferenceCounts,
}

/// Shared immutable inputs reused while evaluating one replica slot target.
struct SlotTargetingContext<'a> {
    service_id: Uuid,
    service_name: &'a str,
    template_name: &'a str,
    replica: u16,
    preferences: &'a [ServicePlacementPreference],
    total_counts: &'a HashMap<Uuid, usize>,
    template_counts: &'a HashMap<(Uuid, &'a str), usize>,
    preference_inventory: &'a PlacementPreferenceInventory,
}

/// Spread-specific balancing bounds for one candidate set.
#[derive(Clone, Copy)]
struct SpreadLimits {
    service_max: usize,
    template_cap: usize,
}

/// Builds the candidate metadata needed by spread and binpack slot selection.
fn slot_target_candidate(context: &SlotTargetingContext<'_>, node_id: Uuid) -> SlotTargetCandidate {
    SlotTargetCandidate {
        node_id,
        rendezvous_score: rendezvous_score(
            context.service_id,
            context.template_name,
            context.replica,
            node_id,
        ),
        total_count: context.total_counts.get(&node_id).copied().unwrap_or(0),
        template_count: context
            .template_counts
            .get(&(node_id, context.template_name))
            .copied()
            .unwrap_or(0),
        preference_counts: if context.preferences.is_empty() {
            PlacementPreferenceCounts::default()
        } else {
            context.preference_inventory.counts_for(
                node_id,
                context.service_name,
                context.template_name,
            )
        },
    }
}

/// Returns true when rendezvous hashing ranks the new candidate first.
///
/// The lower UUID resolves the unlikely case where two nodes have the same
/// score. This preserves the order previously produced by sorting every node.
fn rendezvous_prefers_candidate(candidate: SlotTargetCandidate, best: SlotTargetCandidate) -> bool {
    candidate.rendezvous_score > best.rendezvous_score
        || (candidate.rendezvous_score == best.rendezvous_score && candidate.node_id < best.node_id)
}

/// Compares two candidate snapshots according to the declared soft placement preferences.
fn preference_ordering(
    preferences: &[ServicePlacementPreference],
    left: SlotTargetCandidate,
    right: SlotTargetCandidate,
) -> Ordering {
    compare_placement_preference_counts(
        preferences,
        left.preference_counts,
        right.preference_counts,
    )
}

/// Returns true when the new spread candidate is preferable to the current best candidate.
///
/// Spread first honors explicit soft preferences, then keeps the service-wide replica count low,
/// then keeps the template-local count low, and finally falls back to rendezvous rank to keep
/// ownership deterministic.
fn spread_prefers_candidate(
    preferences: &[ServicePlacementPreference],
    candidate: SlotTargetCandidate,
    best: SlotTargetCandidate,
) -> bool {
    let preference_cmp = preference_ordering(preferences, candidate, best);
    if preference_cmp != Ordering::Equal {
        return preference_cmp.is_gt();
    }

    let spreads_service_more_evenly = candidate.total_count < best.total_count;
    if spreads_service_more_evenly {
        return true;
    }
    let has_same_service_load = candidate.total_count == best.total_count;
    if !has_same_service_load {
        return false;
    }

    let spreads_template_more_evenly = candidate.template_count < best.template_count;
    if spreads_template_more_evenly {
        return true;
    }
    let has_same_template_load = candidate.template_count == best.template_count;
    if !has_same_template_load {
        return false;
    }

    rendezvous_prefers_candidate(candidate, best)
}

/// Returns true when the new binpack candidate is preferable to the current best candidate.
///
/// Binpack still lets explicit soft preferences win first. Once two candidates are equally
/// preferred, it chooses the node that is already the fullest for this service, then for this
/// template, and finally uses rendezvous rank as the deterministic tie-breaker.
fn binpack_prefers_candidate(
    preferences: &[ServicePlacementPreference],
    candidate: SlotTargetCandidate,
    best: SlotTargetCandidate,
) -> bool {
    let preference_cmp = preference_ordering(preferences, candidate, best);
    if preference_cmp != Ordering::Equal {
        return preference_cmp.is_gt();
    }

    let packs_more_service_replicas = candidate.total_count > best.total_count;
    if packs_more_service_replicas {
        return true;
    }
    let has_same_service_load = candidate.total_count == best.total_count;
    if !has_same_service_load {
        return false;
    }

    let packs_more_template_replicas = candidate.template_count > best.template_count;
    if packs_more_template_replicas {
        return true;
    }
    let has_same_template_load = candidate.template_count == best.template_count;
    if !has_same_template_load {
        return false;
    }

    rendezvous_prefers_candidate(candidate, best)
}

/// Chooses one slot target while keeping both service-wide and template-local replica counts even.
///
/// Spread tries to keep the overall service balanced first, while also avoiding
/// concentrating too many replicas from the same template onto one node. When
/// those two goals conflict, service-wide balance wins because it affects the
/// entire deployment shape rather than a single template slice.
fn choose_spread_slot_target(
    context: &SlotTargetingContext<'_>,
    candidates: impl Iterator<Item = Uuid>,
    limits: SpreadLimits,
) -> Option<Uuid> {
    if !context.preferences.is_empty() {
        // Explicit soft preferences should outrank spread's balancing caps. The spread
        // comparator still uses service/template load as a secondary signal, so this path
        // keeps the deployment stable without forcing operators to switch strategies just
        // to co-locate or separate replicas deliberately.
        let mut best: Option<SlotTargetCandidate> = None;

        for node_id in candidates {
            let candidate = slot_target_candidate(context, node_id);

            match best {
                None => best = Some(candidate),
                Some(current_best)
                    if spread_prefers_candidate(context.preferences, candidate, current_best) =>
                {
                    best = Some(candidate);
                }
                _ => {}
            }
        }

        return best.map(|candidate| candidate.node_id);
    }

    let mut best_with_template_capacity: Option<SlotTargetCandidate> = None;
    let mut best_with_service_capacity: Option<SlotTargetCandidate> = None;
    let mut best_without_capacity: Option<SlotTargetCandidate> = None;

    for node_id in candidates {
        let candidate = slot_target_candidate(context, node_id);
        let service_has_capacity = candidate.total_count < limits.service_max;
        let template_has_capacity = candidate.template_count < limits.template_cap;

        match best_without_capacity {
            None => best_without_capacity = Some(candidate),
            Some(best) if rendezvous_prefers_candidate(candidate, best) => {
                best_without_capacity = Some(candidate);
            }
            _ => {}
        }

        if service_has_capacity {
            match best_with_service_capacity {
                None => best_with_service_capacity = Some(candidate),
                Some(best) if spread_prefers_candidate(context.preferences, candidate, best) => {
                    best_with_service_capacity = Some(candidate);
                }
                _ => {}
            }
        }

        if service_has_capacity && template_has_capacity {
            match best_with_template_capacity {
                None => best_with_template_capacity = Some(candidate),
                Some(best) if spread_prefers_candidate(context.preferences, candidate, best) => {
                    best_with_template_capacity = Some(candidate);
                }
                _ => {}
            }
        }
    }

    best_with_template_capacity
        .or(best_with_service_capacity)
        // Hard constraints can leave every candidate above the preferred
        // spread cap. A valid constrained target is better than no target.
        .or(best_without_capacity)
        .map(|candidate| candidate.node_id)
}

/// Chooses one slot target by reusing the fullest matching node before opening a new node.
///
/// Binpack intentionally inverts spread's balancing goal. It prefers the node
/// that already carries the most replicas for this service, then the most
/// replicas for this template, and only falls back to rendezvous rank when the
/// current packing level is identical.
fn choose_binpack_slot_target(
    context: &SlotTargetingContext<'_>,
    candidates: impl Iterator<Item = Uuid>,
) -> Option<Uuid> {
    let mut best: Option<SlotTargetCandidate> = None;

    for node_id in candidates {
        let candidate = slot_target_candidate(context, node_id);

        match best {
            None => best = Some(candidate),
            Some(current_best)
                if binpack_prefers_candidate(context.preferences, candidate, current_best) =>
            {
                best = Some(candidate);
            }
            _ => {}
        }
    }

    best.map(|candidate| candidate.node_id)
}

/// Computes the maximum number of replicas a node should hold for even distribution.
fn max_replicas_per_node(replicas: usize, node_count: usize) -> usize {
    if node_count == 0 {
        return 0;
    }
    replicas.div_ceil(node_count)
}

/// Computes the rendezvous hash score for a node given a replica identity.
fn rendezvous_score(service_id: Uuid, template: &str, replica: u16, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(service_id.as_bytes());
    hasher.update(template.as_bytes());
    hasher.update(&replica.to_le_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Selects the deterministic owner node for a replica slot so rescheduling is distributed.
pub(super) fn select_slot_owner(
    service_id: Uuid,
    template: &str,
    replica: u16,
    candidates: &[Uuid],
) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = slot_owner_score(service_id, template, replica, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => {
                best = Some((*node_id, score));
            }
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Picks the cleanup owner for an extra task so only one node prunes it.
pub(super) fn select_task_owner(task_id: Uuid, candidates: &[Uuid]) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = task_owner_score(task_id, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => {
                best = Some((*node_id, score));
            }
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Selects the deterministic owner for one service generation so only one node executes rollout.
pub(crate) fn select_generation_owner(
    service_id: Uuid,
    service_epoch: u64,
    candidates: &[Uuid],
) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = generation_owner_score(service_id, service_epoch, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => {
                best = Some((*node_id, score));
            }
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Selects the deterministic autoscale owner for one service.
///
/// Autoscale ownership intentionally excludes the service epoch so the owner
/// remains stable across the generation updates produced by scale decisions.
pub(crate) fn select_autoscale_owner(service_id: Uuid, candidates: &[Uuid]) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = autoscale_owner_score(service_id, *node_id);
        match best {
            None => best = Some((*node_id, score)),
            Some((_, best_score)) if score > best_score => {
                best = Some((*node_id, score));
            }
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Divides target nodes into groups of at most `max_nodes_per_group` nodes.
///
/// Unsorted input is normalized so group membership does not depend on input
/// order. Already sorted production input avoids another sort. This step does
/// not choose coordinators because task limits may split a group later.
pub(super) fn build_service_deployment_groups(
    target_node_ids: &[Uuid],
    max_nodes_per_group: usize,
) -> Vec<ServiceDeploymentGroup> {
    if max_nodes_per_group == 0 || target_node_ids.is_empty() {
        return Vec::new();
    }

    let mut targets = target_node_ids.to_vec();
    if !targets.is_sorted() {
        targets.sort_unstable();
    }
    targets.dedup();

    targets
        .chunks(max_nodes_per_group)
        .map(|group_nodes| ServiceDeploymentGroup {
            target_node_ids: group_nodes.to_vec(),
        })
        .collect()
}

/// Returns the candidate with the highest rendezvous score.
///
/// A score collision is unlikely but possible. Choosing the lower UUID on a tie
/// makes the result independent of input order without sorting the candidates.
fn select_highest_scoring_coordinator(
    service_id: Uuid,
    service_epoch: u64,
    batch_index: usize,
    candidates: impl IntoIterator<Item = Uuid>,
) -> Option<Uuid> {
    let mut best: Option<(Uuid, u128)> = None;
    for node_id in candidates {
        let score = deployment_coordinator_score(service_id, service_epoch, batch_index, node_id);
        match best {
            None => best = Some((node_id, score)),
            Some((best_node_id, best_score))
                if score > best_score || (score == best_score && node_id < best_node_id) =>
            {
                best = Some((node_id, score));
            }
            _ => {}
        }
    }
    best.map(|(node_id, _)| node_id)
}

/// Computes the rendezvous score for slot ownership selection.
fn slot_owner_score(service_id: Uuid, template: &str, replica: u16, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"owner");
    hasher.update(service_id.as_bytes());
    hasher.update(template.as_bytes());
    hasher.update(&replica.to_le_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Computes the rendezvous score used to choose the cleanup owner for extra tasks.
fn task_owner_score(task_id: Uuid, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"cleanup");
    hasher.update(task_id.as_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Computes the rendezvous score used to choose one rollout owner for a service generation.
fn generation_owner_score(service_id: Uuid, service_epoch: u64, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"generation");
    hasher.update(service_id.as_bytes());
    hasher.update(&service_epoch.to_le_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Computes the rendezvous score used to choose one autoscale owner for a service.
fn autoscale_owner_score(service_id: Uuid, node_id: Uuid) -> u128 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"autoscale");
    hasher.update(service_id.as_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

/// Computes the rendezvous score used to choose a deployment coordinator.
fn deployment_coordinator_score(
    service_id: Uuid,
    service_epoch: u64,
    batch_index: usize,
    node_id: Uuid,
) -> u128 {
    let mut hasher = blake3::Hasher::new();
    // This label is part of the hash input. Changing it would reassign groups.
    hasher.update(b"deployment-shard");
    hasher.update(service_id.as_bytes());
    hasher.update(&service_epoch.to_le_bytes());
    hasher.update(&batch_index.to_le_bytes());
    hasher.update(node_id.as_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest.as_bytes()[..16]);
    u128::from_le_bytes(bytes)
}

#[cfg(test)]
mod tests {
    use super::{
        ServiceLocality, ServicePlacementInventory, ServicePlacementNode, SlotKey,
        SlotTargetCandidate, compute_slot_targets_with_placement, rendezvous_prefers_candidate,
        select_autoscale_owner,
    };
    use crate::runtime::support::{RuntimeSupportContract, RuntimeSupportProfile};
    use crate::scheduler::placement::{
        PlacementConstraint, PlacementConstraintSelector, PlacementNode, PlacementPolicy,
        PlacementStrategy, ServicePlacementPreference,
    };
    use crate::services::types::TaskTemplateSpecValue;
    use crate::topology::peers::PeerLabel;
    use crate::workload::model::{ExecutionPlatform, IsolationMode};
    use crate::workload::types::ExecutionSpec;
    use uuid::Uuid;

    /// Autoscale owner selection should be deterministic and independent from service epochs.
    #[test]
    fn autoscale_owner_selection_is_stable_for_service() {
        let service_id = Uuid::new_v4();
        let mut candidates = vec![Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4()];
        let first = select_autoscale_owner(service_id, &candidates).expect("owner");
        candidates.reverse();
        let second = select_autoscale_owner(service_id, &candidates).expect("owner");

        assert_eq!(first, second);
    }

    /// Hard placement constraints should restrict deterministic slot targeting to matching nodes.
    #[test]
    fn slot_targets_honor_template_placement_constraints() {
        let service_id = Uuid::new_v4();
        let east = Uuid::new_v4();
        let west = Uuid::new_v4();
        let template = template_with_constraints(
            "backend",
            1,
            vec![
                PlacementConstraint::eq(
                    PlacementConstraintSelector::node_label("topology.zone"),
                    "west",
                )
                .expect("west label constraint"),
            ],
        );
        let targets = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template],
            &[east, west],
            &[placement_node(east, "east"), placement_node(west, "west")],
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("placement-filtered slot targets should build");

        assert_eq!(
            targets.get(&SlotKey::new(service_id, "backend", 1)),
            Some(&west)
        );
    }

    /// A node must advertise the complete contract and support the template's admitted image.
    #[test]
    fn slot_targets_match_runtime_and_image_architecture() {
        let service_id = Uuid::new_v4();
        let container_node = Uuid::new_v4();
        let matching_vm_node = Uuid::new_v4();
        let wrong_arch_vm_node = Uuid::new_v4();
        let vm_without_exec = Uuid::new_v4();

        let mut vm = template_with_constraints("vm", 2, Vec::new());
        vm.execution_platform = ExecutionPlatform::MicroVm;
        vm.execution.pre_stop_command = Some(vec!["/shutdown".into()]);
        let (mut image, _, _) = crate::workload::execution::test_execution_metadata();
        image.sandbox_policy = None;
        image.preparation_format = 1;
        image.boot_bundle_reference =
            Some(format!("registry.example/boot@sha256:{}", "ef".repeat(32)));
        image.image_platforms[0].boot_manifest_digest = Some(format!("sha256:{}", "de".repeat(32)));
        vm.execution.resolved_execution = Some(image);
        let container = template_with_constraints("container", 1, Vec::new());

        let vm_contract =
            RuntimeSupportContract::new(ExecutionPlatform::MicroVm, IsolationMode::Standard, None);
        let vm_support =
            RuntimeSupportProfile::from_contracts([vm_contract.clone().with_features(["exec"])]);
        let mut arm_vm = placement_node(matching_vm_node, "east");
        arm_vm.placement.platform_arch = "aarch64".into();
        arm_vm.runtime_support = vm_support.clone();

        let mut amd_vm = placement_node(wrong_arch_vm_node, "west");
        amd_vm.runtime_support = vm_support;

        let mut limited_vm = placement_node(vm_without_exec, "east");
        limited_vm.placement.platform_arch = "aarch64".into();
        limited_vm.runtime_support = RuntimeSupportProfile::from_contracts([vm_contract]);

        let mut nodes = [
            placement_node(container_node, "east"),
            arm_vm,
            amd_vm,
            limited_vm,
        ];
        let eligible_nodes = nodes.each_ref().map(|node| node.placement.node_id);
        let templates = [container, vm];

        let targets = compute_slot_targets_with_placement(
            service_id,
            "mixed-service",
            &templates,
            &eligible_nodes,
            &nodes,
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("target both supported templates");

        assert_eq!(
            targets.get(&SlotKey::new(service_id, "container", 1)),
            Some(&container_node),
        );
        for replica in 1..=2 {
            assert_eq!(
                targets.get(&SlotKey::new(service_id, "vm", replica)),
                Some(&matching_vm_node),
            );
        }

        nodes[1].runtime_support = RuntimeSupportProfile::from_contracts([]);
        let targets = compute_slot_targets_with_placement(
            service_id,
            "mixed-service",
            &templates,
            &eligible_nodes,
            &nodes,
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("retain eligible container targets after Firecracker support is withdrawn");

        assert_eq!(targets.len(), 1);
        assert_eq!(
            targets.get(&SlotKey::new(service_id, "container", 1)),
            Some(&container_node),
        );
    }

    /// Deterministic slot targeting should fail fast when no eligible node satisfies a template.
    #[test]
    fn slot_targets_reject_unsatisfied_template_constraints() {
        let service_id = Uuid::new_v4();
        let east = Uuid::new_v4();
        let template = template_with_constraints(
            "backend",
            1,
            vec![
                PlacementConstraint::eq(
                    PlacementConstraintSelector::node_label("topology.zone"),
                    "west",
                )
                .expect("west label constraint"),
            ],
        );
        let err = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template],
            &[east],
            &[placement_node(east, "east")],
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect_err("unsatisfied placement constraints should fail");

        assert!(
            err.to_string().contains("exclude every eligible node"),
            "unexpected error: {err:#}"
        );
    }

    /// Binpack should keep the same result when candidate input order changes.
    #[test]
    fn binpack_slot_targets_are_deterministic() {
        let service_id = Uuid::from_u128(42);
        let candidates = (1u128..=4).map(Uuid::from_u128).collect::<Vec<_>>();
        let mut reversed = candidates.clone();
        reversed.reverse();
        let mut template = template_with_constraints("backend", 8, Vec::new());
        template.placement_preferences.clear();
        template.execution.placement.strategy = PlacementStrategy::Binpack;

        let targets = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template.clone()],
            &candidates,
            &[],
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("binpack targets");
        let reversed_targets = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template],
            &reversed,
            &[],
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("reversed binpack targets");

        assert_eq!(targets, reversed_targets);
        let first_target = targets.values().next().copied().expect("target");
        assert!(targets.values().all(|node_id| *node_id == first_target));
    }

    /// The memory request prefers the RTX worker but can run on either.
    /// Place the compute request first because it needs the only RTX.
    #[test]
    fn gpu_service_targets_prioritize_the_fewest_matching_devices() {
        use crate::gpu::{GpuCapabilities, GpuCapacity, GpuInventory};

        let service = Uuid::from_u128(42);
        let [rtx, a100] = [1, 2].map(Uuid::from_u128);
        let mut inventory = ServicePlacementInventory::default();
        inventory
            .preferences
            .record_service_replica(rtx, "demo", "existing");
        for (node, memory_gib, compute) in [(rtx, 24, "8.9"), (a100, 80, "8.0")] {
            let group = GpuCapacity {
                platform: ExecutionPlatform::Oci,
                capabilities: GpuCapabilities {
                    memory_bytes: memory_gib << 30,
                    compute_capability: compute.parse().unwrap(),
                    ..Default::default()
                },
                count: 1,
            };
            inventory
                .free_gpus
                .insert(node, GpuInventory::remote(std::iter::once(group)));
        }

        let mut memory = template_with_constraints("memory", 1, Vec::new());
        memory.execution.gpu.count = 1;
        memory.execution.gpu.min_memory_bytes = 16 << 30;
        let mut compute = template_with_constraints("vision", 1, Vec::new());
        compute.execution.gpu.count = 1;
        compute.execution.gpu.min_compute_capability = "8.9".parse().unwrap();

        let targets = compute_slot_targets_with_placement(
            service,
            "demo",
            &[memory, compute],
            &[rtx, a100],
            &[],
            &inventory,
            ServiceLocality::default(),
        )
        .expect("place both GPU templates");

        assert_eq!(targets.get(&SlotKey::new(service, "vision", 1)), Some(&rtx));
        assert_eq!(
            targets.get(&SlotKey::new(service, "memory", 1)),
            Some(&a100)
        );
    }

    /// A busy worker keeps its existing GPU replica. New replicas can only
    /// target nodes with enough free cards of the requested model.
    #[test]
    fn gpu_service_targets_respect_running_replicas_and_remaining_devices() {
        use crate::gpu::{GpuCapabilities, GpuCapacity, GpuInventory};

        let service_id = Uuid::new_v4();
        let [busy, compatible, other] = [1, 2, 3].map(Uuid::from_u128);
        let mut template = template_with_constraints("inference", 3, Vec::new());
        template.execution.gpu = mantissa_client::gpu::GpuRequest {
            count: 1,
            model: "H100".into(),
            ..Default::default()
        };
        let mut inventory = ServicePlacementInventory::default();
        let slot = |replica| SlotKey::new(service_id, "inference", replica);
        inventory.running_slots.insert(slot(1), busy);
        for (node_id, model) in [
            (compatible, "NVIDIA H100 80GB HBM3"),
            (other, "NVIDIA A100"),
        ] {
            let group = GpuCapacity {
                platform: ExecutionPlatform::Oci,
                capabilities: GpuCapabilities {
                    model: model.into(),
                    ..Default::default()
                },
                count: 1,
            };
            inventory
                .free_gpus
                .insert(node_id, GpuInventory::remote(std::iter::once(group)));
        }

        let targets = compute_slot_targets_with_placement(
            service_id,
            "demo",
            &[template],
            &[busy, compatible, other],
            &[],
            &inventory,
            ServiceLocality::default(),
        )
        .expect("choose GPU targets");

        assert_eq!(targets.get(&slot(1)), Some(&busy));
        assert_eq!(targets.get(&slot(2)), Some(&compatible));
        assert!(
            !targets.contains_key(&slot(3)),
            "the same H100 was counted twice"
        );
    }

    /// Service affinity should remain more important than rendezvous score.
    #[test]
    fn slot_targets_honor_service_affinity() {
        let service_id = Uuid::from_u128(43);
        let other = Uuid::from_u128(1);
        let preferred = Uuid::from_u128(2);
        let template = template_with_constraints("backend", 1, Vec::new());
        let mut inventory = ServicePlacementInventory::default();
        inventory
            .preferences
            .record_service_replica(preferred, "demo-service", "other-template");

        let targets = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template],
            &[other, preferred],
            &[],
            &inventory,
            ServiceLocality::default(),
        )
        .expect("affinity targets");

        assert_eq!(
            targets.get(&SlotKey::new(service_id, "backend", 1)),
            Some(&preferred)
        );
    }

    /// Hard constraints should still place replicas after the spread cap is full.
    #[test]
    fn constrained_slot_targets_fall_back_after_spread_cap() {
        let service_id = Uuid::from_u128(44);
        let selected = Uuid::from_u128(1);
        let other_nodes = [Uuid::from_u128(2), Uuid::from_u128(3), Uuid::from_u128(4)];
        let mut candidates = vec![selected];
        candidates.extend(other_nodes);
        let mut placement_nodes = vec![placement_node(selected, "west")];
        placement_nodes.extend(
            other_nodes
                .into_iter()
                .map(|node_id| placement_node(node_id, "east")),
        );
        let mut template = template_with_constraints(
            "backend",
            2,
            vec![
                PlacementConstraint::eq(
                    PlacementConstraintSelector::node_label("topology.zone"),
                    "west",
                )
                .expect("west label constraint"),
            ],
        );
        template.placement_preferences.clear();

        let targets = compute_slot_targets_with_placement(
            service_id,
            "demo-service",
            &[template],
            &candidates,
            &placement_nodes,
            &ServicePlacementInventory::default(),
            ServiceLocality::default(),
        )
        .expect("constrained targets");

        assert_eq!(targets.len(), 2);
        assert!(targets.values().all(|node_id| *node_id == selected));
    }

    /// Equal rendezvous scores should retain the old lower-UUID tie-breaker.
    #[test]
    fn rendezvous_score_ties_choose_lower_uuid() {
        let candidate = SlotTargetCandidate {
            node_id: Uuid::from_u128(1),
            rendezvous_score: 7,
            total_count: 0,
            template_count: 0,
            preference_counts: Default::default(),
        };
        let best = SlotTargetCandidate {
            node_id: Uuid::from_u128(2),
            ..candidate
        };

        assert!(rendezvous_prefers_candidate(candidate, best));
        assert!(!rendezvous_prefers_candidate(best, candidate));
    }

    /// Builds one task template with the provided hard placement constraints for ownership tests.
    fn template_with_constraints(
        name: &str,
        replicas: u16,
        constraints: Vec<PlacementConstraint>,
    ) -> TaskTemplateSpecValue {
        TaskTemplateSpecValue {
            name: name.to_string(),
            execution_platform: Default::default(),
            isolation_mode: Default::default(),
            isolation_profile: None,
            execution: ExecutionSpec {
                resolved_execution: None,
                sandbox_policy: None,
                image: "ghcr.io/example/backend:latest".to_string(),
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
                placement: PlacementPolicy {
                    constraints,
                    strategy: PlacementStrategy::Spread,
                },
            },
            placement_preferences: vec![ServicePlacementPreference::ServiceAffinity],
            autoscale: None,
            depends_on: Vec::new(),
            replicas,
            readiness: None,
            public_port: None,
            public_protocol: None,
            public_source_cidrs: Vec::new(),
            public_ingress: Default::default(),
        }
    }

    /// Builds one scheduler-visible node record carrying a topology zone label for tests.
    fn placement_node(node_id: Uuid, zone: &str) -> ServicePlacementNode {
        ServicePlacementNode {
            placement: PlacementNode::new(
                node_id,
                format!("worker-{zone}"),
                "10.0.0.1:7000",
                "linux",
                "amd64",
                vec![PeerLabel {
                    key: "topology.zone".to_string(),
                    value: zone.to_string(),
                }],
            ),
            runtime_support: RuntimeSupportProfile::default(),
        }
    }
}
