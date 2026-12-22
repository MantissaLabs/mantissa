use super::*;
use crate::network::types::NetworkServiceDependencyRequirement;

/// Immutable inputs used to derive deterministic service slot targets.
pub(super) struct SlotTargetContext<'a> {
    pub(super) service_name: &'a str,
    pub(super) service_id: Uuid,
    pub(super) service_epoch: u64,
    pub(super) task_templates: &'a [TaskTemplateSpecValue],
    pub(super) eligible_nodes: &'a [Uuid],
    pub(super) placement_nodes: &'a [ServicePlacementNode],
    pub(super) placement_inventory: &'a ServicePlacementInventory,
    pub(super) network_registry: &'a NetworkRegistry,
    pub(super) volume_registry: &'a VolumeRegistry,
}

/// Builds the individual workload start requests for every replica defined in the service manifest.
pub(super) fn build_start_requests(
    context: SlotTargetContext<'_>,
) -> anyhow::Result<Vec<WorkloadStartRequest>> {
    let slot_targets = compute_effective_slot_targets(&context)?;
    let mut requests = Vec::new();
    for template in context.task_templates {
        for replica_idx in 0..template.replicas {
            let replica_number = replica_idx + 1;
            let desired_id = crate::services::types::derive_service_replica_id(
                context.service_id,
                context.service_epoch,
                &template.name,
                replica_number,
            );
            let key = SlotKey::new(context.service_id, &template.name, replica_number);
            let target_node = slot_targets.get(&key).copied();
            let mut request = template.replica_start_request(
                context.service_name,
                context.service_epoch,
                replica_number,
                desired_id,
                target_node,
            );
            request.dependency_requirements = dependency_requirements_for_template(
                context.service_name,
                template,
                context.task_templates,
            );
            requests.push(request);
        }
    }
    Ok(requests)
}

/// Builds workload start requests only for replicas still missing from the current manifest.
pub(super) fn build_missing_template_requests(
    service_name: &str,
    service_id: Uuid,
    service_epoch: u64,
    template: &TaskTemplateSpecValue,
    task_templates: &[TaskTemplateSpecValue],
    assignments: &BTreeMap<(String, u16), Uuid>,
    slot_targets: &HashMap<SlotKey, Uuid>,
) -> Vec<WorkloadStartRequest> {
    let mut requests = Vec::new();
    for replica in 1..=template.replicas {
        if assignments.contains_key(&(template.name.clone(), replica)) {
            continue;
        }

        let desired_id = crate::services::types::derive_service_replica_id(
            service_id,
            service_epoch,
            &template.name,
            replica,
        );
        let key = SlotKey::new(service_id, &template.name, replica);
        let target_node = slot_targets.get(&key).copied();
        let mut request = template.replica_start_request(
            service_name,
            service_epoch,
            replica,
            desired_id,
            target_node,
        );
        request.dependency_requirements =
            dependency_requirements_for_template(service_name, template, task_templates);
        requests.push(request);
    }
    requests
}

/// Builds target-admission dependency checks for upstream templates that share a network.
fn dependency_requirements_for_template(
    service_name: &str,
    template: &TaskTemplateSpecValue,
    task_templates: &[TaskTemplateSpecValue],
) -> Vec<NetworkServiceDependencyRequirement> {
    if template.depends_on.is_empty() || template.execution.networks.is_empty() {
        return Vec::new();
    }

    let downstream_networks = template
        .execution
        .networks
        .iter()
        .map(|network| network.network_id)
        .collect::<HashSet<_>>();
    let templates_by_name = task_templates
        .iter()
        .map(|candidate| (candidate.name.as_str(), candidate))
        .collect::<HashMap<_, _>>();
    let mut requirements = Vec::new();
    for dependency_name in &template.depends_on {
        let Some(dependency) = templates_by_name.get(dependency_name.as_str()) else {
            continue;
        };
        for network in &dependency.execution.networks {
            if downstream_networks.contains(&network.network_id) {
                requirements.push(NetworkServiceDependencyRequirement {
                    network_id: network.network_id,
                    service_name: service_name.to_string(),
                    template_name: dependency.name.clone(),
                });
            }
        }
    }

    requirements.sort_by(|left, right| {
        left.network_id
            .cmp(&right.network_id)
            .then_with(|| left.service_name.cmp(&right.service_name))
            .then_with(|| left.template_name.cmp(&right.template_name))
    });
    requirements.dedup();
    requirements
}

/// Resolve local volumes and bridge dependencies before choosing nodes. Moving a
/// replica afterwards would leave its GPUs charged to the wrong node.
pub(super) fn compute_effective_slot_targets(
    context: &SlotTargetContext<'_>,
) -> anyhow::Result<HashMap<SlotKey, Uuid>> {
    let templates = context.task_templates;
    let by_name: HashMap<_, _> = templates
        .iter()
        .enumerate()
        .map(|(index, template)| (template.name.as_str(), index))
        .collect();
    let mut locality = ServiceLocality::default();

    for (index, template) in templates.iter().enumerate() {
        if let Some(node) =
            resolve_template_volume_target(context.volume_registry, &template.volumes)?
        {
            locality.volume_nodes.insert(index, node);
        }

        for name in &template.depends_on {
            let Some(&upstream) = by_name.get(name.as_str()) else {
                continue;
            };
            let dependency = &templates[upstream];
            if !templates_share_bridge_network(template, dependency, context.network_registry)? {
                continue;
            }

            if dependency.replicas == 0 && template.replicas > 0 {
                return Err(anyhow!(
                    "service '{}' template '{}' depends on bridge-local template '{}' but the dependency has no replicas",
                    context.service_name,
                    template.name,
                    dependency.name
                ));
            }

            // Match downstream replicas to upstream replicas in round-robin order.
            for replica in 1..=template.replicas {
                let upstream_replica = (replica - 1) % dependency.replicas + 1;
                locality.link((index, replica), (upstream, upstream_replica));
            }
        }
    }

    compute_slot_targets_with_placement(
        context.service_id,
        context.service_name,
        templates,
        context.eligible_nodes,
        context.placement_nodes,
        context.placement_inventory,
        locality,
    )
}

/// Return whether two templates share at least one node-local bridge network.
fn templates_share_bridge_network(
    left: &TaskTemplateSpecValue,
    right: &TaskTemplateSpecValue,
    network_registry: &NetworkRegistry,
) -> anyhow::Result<bool> {
    let right_networks: HashSet<_> = right.required_network_ids().into_iter().collect();
    let shared = left
        .networks
        .iter()
        .map(|network| network.network_id)
        .filter(|id| right_networks.contains(id));

    networks_require_pinned_target(network_registry, shared)
}

/// Collect free GPUs and existing replicas. A running replica already owns
/// its cards and may determine where its bridge dependencies can start.
pub(super) async fn build_placement_inventory(
    workload_manager: &WorkloadManager,
    service_name: &str,
    templates: &[TaskTemplateSpecValue],
) -> anyhow::Result<ServicePlacementInventory> {
    let workloads = workload_manager
        .list_workloads(&TaskStateFilter::active_only())
        .await?;
    let mut inventory = ServicePlacementInventory::default();
    let by_name: HashMap<_, _> = templates
        .iter()
        .filter(|template| !template.gpu.is_empty() || !template.networks.is_empty())
        .map(|template| (template.name.as_str(), template))
        .collect();

    if templates.iter().any(|template| !template.gpu.is_empty()) {
        inventory.free_gpus = workload_manager.available_gpu_inventory()?;
    }

    let service_id = compute_service_id(service_name);
    for workload in workloads {
        let Some(owner) = workload.service_owner() else {
            continue;
        };
        inventory.preferences.record_service_replica(
            workload.node_id,
            &owner.service_name,
            &owner.template,
        );

        if owner.service_name == service_name
            && let Some(template) = by_name.get(owner.template.as_str())
            && workload.gpu == template.gpu
            && workload.execution_platform == template.execution_platform
        {
            let key = SlotKey::new(service_id, &owner.template, owner.replica);
            inventory.running_slots.insert(key, workload.node_id);
        }
    }

    Ok(inventory)
}

/// Resolves one hard target node when a template mounts bound node-local volumes.
///
/// Replicated bindings are deliberately excluded. Their writer can move between active copies,
/// and the workload scheduler owns that active-copy constraint and the corresponding CRDT rebind.
pub(super) fn resolve_template_volume_target(
    volume_registry: &VolumeRegistry,
    mounts: &[WorkloadVolumeMount],
) -> anyhow::Result<Option<Uuid>> {
    let mut bound_node: Option<Uuid> = None;
    for mount in mounts {
        let spec = volume_registry.get_spec(mount.volume_id)?.ok_or_else(|| {
            anyhow!(
                "unknown volume '{}' ({})",
                mount.volume_name,
                mount.volume_id
            )
        })?;
        if !matches!(spec.driver, VolumeDriver::Local(_)) {
            continue;
        }
        let Some(node_id) = spec.bound_node_id else {
            continue;
        };
        match bound_node {
            Some(current) if current != node_id => {
                return Err(anyhow!(
                    "mounted volumes are bound to different nodes for one task template"
                ));
            }
            None => bound_node = Some(node_id),
            _ => {}
        }
    }
    Ok(bound_node)
}

/// Returns true when a bound node-local volume prevents movement to another node.
pub(super) fn mounted_volumes_require_pinned_target(
    volume_registry: &VolumeRegistry,
    mounts: &[WorkloadVolumeMount],
) -> anyhow::Result<bool> {
    Ok(resolve_template_volume_target(volume_registry, mounts)?.is_some())
}

/// Returns true when any task request in the batch must preserve its explicit node target.
pub(super) fn requests_require_pinned_targets(
    volume_registry: &VolumeRegistry,
    network_registry: &NetworkRegistry,
    requests: &[WorkloadStartRequest],
) -> anyhow::Result<bool> {
    for request in requests {
        if mounted_volumes_require_pinned_target(volume_registry, &request.volumes)? {
            return Ok(true);
        }
        if request.target_node.is_some()
            && networks_require_pinned_target(network_registry, request.networks.iter().copied())?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Keep the selected node during launch and repair when a network only
/// connects workloads on that node.
pub(super) fn networks_require_pinned_target(
    registry: &NetworkRegistry,
    networks: impl Iterator<Item = Uuid>,
) -> anyhow::Result<bool> {
    for id in networks {
        if registry
            .get_spec(id)?
            .is_some_and(|spec| spec.driver.is_node_local())
        {
            return Ok(true);
        }
    }

    Ok(false)
}

/// Returns true when the error chain represents a recoverable volume availability issue.
pub(super) fn is_volume_unavailable_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| cause.is::<VolumeAccessError>())
}

/// Collects the sorted set of nodes that remain eligible for service placement.
pub(super) fn build_eligible_nodes<I>(
    local_node_id: Uuid,
    local_schedulable: bool,
    local_down: bool,
    peer_states: I,
) -> Vec<Uuid>
where
    I: IntoIterator<Item = (Uuid, bool, bool)>,
{
    let mut nodes: BTreeSet<Uuid> = BTreeSet::new();
    if local_schedulable && !local_down {
        nodes.insert(local_node_id);
    }

    for (peer_id, schedulable, down) in peer_states {
        if schedulable && !down {
            nodes.insert(peer_id);
        }
    }

    nodes.into_iter().collect()
}

/// Returns whether a targeted rollout batch may safely drop its node targets on fallback.
///
/// Multi-node targeted batches encode deterministic spread decisions. Dropping every target after
/// one transient scheduling miss can collapse a balanced scale-out onto fewer nodes and leave the
/// repair work to a later rebalance loop. Only batches that point at zero or one distinct target
/// should use the untargeted fallback path.
pub(super) fn allow_untargeted_fallback(requests: &[WorkloadStartRequest]) -> bool {
    requests
        .iter()
        .filter_map(|request| request.target_node)
        .collect::<HashSet<_>>()
        .len()
        <= 1
}
