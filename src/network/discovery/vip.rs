use super::*;
use crate::network::bpf::overlay_bpf_program_specs;
use std::collections::BTreeSet;

/// Persist the latest public-endpoint outcome back into the replicated service rows.
///
/// Discovery owns public VIP and NodePort publication, so service rows should expose degraded
/// publication explicitly instead of silently appearing healthy while only internal DNS works.
pub(super) async fn apply_public_endpoint_observations(
    services: &ServiceRegistry,
    snapshots: &[PublicEndpointSnapshot],
) -> Result<()> {
    let mut issues_by_service: HashMap<Uuid, BTreeSet<&str>> = HashMap::new();
    for snapshot in snapshots {
        let issues = issues_by_service
            .entry(snapshot.key.service_id)
            .or_default();
        if let Some(detail) = snapshot.detail.as_deref() {
            issues.insert(detail);
        }
    }

    for (service_id, issues) in issues_by_service {
        let Some(mut spec) = services.get(service_id)? else {
            continue;
        };
        if spec.status() != ServiceStatus::Running {
            continue;
        }

        let next_detail = summarize_public_endpoint_issues(&issues);

        if spec.public_endpoint_detail() == next_detail.as_deref() {
            continue;
        }

        spec.set_public_endpoint_detail(next_detail);
        services
            .upsert(spec)
            .await
            .context("persist public endpoint service detail")?;
    }

    Ok(())
}

/// Report one distinct issue in the service detail and count any others.
fn summarize_public_endpoint_issues(issues: &BTreeSet<&str>) -> Option<String> {
    let first = issues.first()?;
    if issues.len() == 1 {
        return Some((*first).to_string());
    }

    let remaining = issues.len() - 1;
    Some(format!(
        "{first}. Other public endpoint issues: {remaining}"
    ))
}

/// Programs the committed VIP with the backends selected for this service.
///
/// Returns the selected VIP and whether dataplane programming succeeded.
pub(super) async fn sync_service_vip_for_backends(
    runtime: &DiscoveryRuntime,
    discovery_name: &str,
    assignment: Option<ServiceVip>,
    backends: &[BackendAddress],
    expose_to_host: bool,
) -> Option<(IpAddr, bool)> {
    let ServiceVip { address: vip, mac } = assignment?;
    if backends
        .iter()
        .any(|backend| backend.ip == vip || backend.ip.is_ipv4() != vip.is_ipv4())
    {
        return None;
    }

    let programmed =
        program_service_vip(runtime, discovery_name, vip, mac, backends, expose_to_host).await;
    Some((vip, programmed))
}

/// Attempt to synchronize VIP metadata into the eBPF maps if they are available, returning whether
/// the dataplane was programmed successfully. Missing maps are warned once per network.
async fn program_service_vip(
    runtime: &DiscoveryRuntime,
    discovery_name: &str,
    vip: IpAddr,
    vip_mac: [u8; 6],
    backends: &[BackendAddress],
    expose_to_host: bool,
) -> bool {
    let Some(lb) = &runtime.bpf_lb else {
        return false;
    };

    match lb.sync_vip(runtime.network_id, vip, vip_mac, backends) {
        Ok(()) => {
            if expose_to_host {
                match ensure_managed_host_vip_neighbor(runtime, vip, vip_mac).await {
                    Ok(()) => {}
                    Err(err) => {
                        debug!(
                            target: "network",
                            network = %runtime.network_id,
                            service = %discovery_name,
                            vip = %vip,
                            "failed to program host neighbour for vip (continuing): {err:#}"
                        );
                    }
                }
            }
            let mut guard = runtime.missing_lb_maps.lock().await;
            guard.remove(&runtime.network_id);
            true
        }
        #[cfg(target_os = "linux")]
        Err(err) if err.is::<crate::network::lb::BackendBudgetExceeded>() => {
            warn!(target: "network", network = %runtime.network_id, service = %discovery_name, %vip,
                "backend table cannot fit the eBPF memory budget: {err:#}");
            false
        }
        Err(err) => {
            // Attempt to heal the maps by re-ensuring BPF programs, then retry once.
            let healed = heal_lb_maps(&runtime.bpf, &runtime.registry, runtime.network_id).await;
            if healed.is_ok()
                && lb
                    .sync_vip(runtime.network_id, vip, vip_mac, backends)
                    .is_ok()
            {
                if expose_to_host {
                    match ensure_managed_host_vip_neighbor(runtime, vip, vip_mac).await {
                        Ok(()) => {}
                        Err(err) => {
                            debug!(
                                target: "network",
                                network = %runtime.network_id,
                                service = %discovery_name,
                                vip = %vip,
                                "failed to program host neighbour for vip after healing (continuing): {err:#}"
                            );
                        }
                    }
                }
                let mut guard = runtime.missing_lb_maps.lock().await;
                guard.remove(&runtime.network_id);
                return true;
            }

            let mut guard = runtime.missing_lb_maps.lock().await;
            if guard.insert(runtime.network_id) {
                warn!(
                    target: "network",
                    network = %runtime.network_id,
                    service = %discovery_name,
                    "failed to sync bpf vip for service; falling back to dns round robin: {err:#}"
                );
            }
            false
        }
    }
}

/// Program and remember one host VIP neighbour owned by this discovery runtime.
async fn ensure_managed_host_vip_neighbor(
    runtime: &DiscoveryRuntime,
    vip: IpAddr,
    vip_mac: [u8; 6],
) -> Result<()> {
    ensure_host_vip_neighbor(runtime.network_id, vip, vip_mac).await?;
    let mut guard = runtime.host_vip_neighbors.lock().await;
    guard.insert(vip);
    Ok(())
}

/// Ensure the local host has a stable neighbour entry for a service VIP.
///
/// Host-originated traffic enters the overlay via a dedicated `mnhost-*` interface. Without an
/// ARP reply, the host neighbour table can remain in `FAILED` and prevent `curl` from reaching
/// the VIP. Programming a permanent neighbour entry ties the VIP to the deterministic VIP MAC so
/// packets reach the bridge tc-ingress load balancer immediately.
async fn ensure_host_vip_neighbor(network_id: Uuid, vip: IpAddr, vip_mac: [u8; 6]) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network_id, vip, vip_mac);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use futures::TryStreamExt;
        use rtnetlink::packet_route::neighbour::NeighbourState;

        let (conn, handle, _) =
            rtnetlink::new_connection().context("open rtnetlink connection for vip neighbour")?;
        tokio::spawn(conn);

        let host_ifname = host_access_host_iface_name(network_id);
        // Keep the first matching host-access link but drain the lookup stream. These
        // VIP neighbour paths run in discovery refreshes, so early stream drops would
        // turn normal publication churn into repeated netlink-proto warnings.
        let mut links = handle
            .link()
            .get()
            .match_name(host_ifname.clone())
            .execute();
        let mut host_index = None;
        while let Some(msg) = links.try_next().await.with_context(|| {
            format!("lookup host access interface {host_ifname} for vip neighbour")
        })? {
            if host_index.is_none() {
                host_index = Some(msg.header.index);
            }
        }
        let Some(host_index) = host_index else {
            debug!(
                target: "network",
                network = %network_id,
                iface = %host_ifname,
                "host access interface missing while programming vip neighbour"
            );
            return Ok(());
        };

        handle
            .neighbours()
            .add(host_index, vip)
            .link_local_address(&vip_mac)
            .state(NeighbourState::Permanent)
            .replace()
            .execute()
            .await
            .with_context(|| format!("program vip neighbour entry for {vip} on {host_ifname}"))?;

        Ok(())
    }
}

/// Remove stale host VIP neighbours that no longer belong to any published service.
pub(super) async fn reconcile_host_vip_neighbors(
    network_id: Uuid,
    desired_vips: &HashSet<IpAddr>,
    managed_vips: &HashSet<IpAddr>,
) -> Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (network_id, desired_vips, managed_vips);
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        use futures::TryStreamExt;
        use rtnetlink::packet_route::AddressFamily;
        use rtnetlink::packet_route::neighbour::{
            NeighbourAddress, NeighbourAttribute, NeighbourMessage,
        };

        let (conn, handle, _) = rtnetlink::new_connection()
            .context("open rtnetlink connection for vip neighbour gc")?;
        tokio::spawn(conn);

        let host_ifname = host_access_host_iface_name(network_id);
        // The GC path uses the same stream-drain pattern as programming: the result is
        // a single link index, but rtnetlink still completes the request asynchronously.
        let mut links = handle
            .link()
            .get()
            .match_name(host_ifname.clone())
            .execute();
        let mut host_index = None;
        while let Some(msg) = links.try_next().await.with_context(|| {
            format!("lookup host access interface {host_ifname} for vip neighbour gc")
        })? {
            if host_index.is_none() {
                host_index = Some(msg.header.index);
            }
        }
        let Some(host_index) = host_index else {
            return Ok(());
        };

        let mut stale_vips = HashSet::new();
        let mut neighs = handle.neighbours().get().execute();
        while let Some(msg) = neighs.try_next().await.with_context(|| {
            format!("enumerate neighbours on host access interface {host_ifname}")
        })? {
            if msg.header.ifindex != host_index {
                continue;
            }

            let vip = msg.attributes.iter().find_map(|attr| match attr {
                NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => {
                    Some(IpAddr::V4(*v4))
                }
                NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => {
                    Some(IpAddr::V6(*v6))
                }
                _ => None,
            });
            if let Some(vip) = vip
                && managed_vips.contains(&vip)
                && !desired_vips.contains(&vip)
            {
                stale_vips.insert(vip);
            }
        }

        for vip in stale_vips {
            let mut message = NeighbourMessage::default();
            message.header.family = match vip {
                IpAddr::V4(_) => AddressFamily::Inet,
                IpAddr::V6(_) => AddressFamily::Inet6,
            };
            message.header.ifindex = host_index;
            let destination = match vip {
                IpAddr::V4(vip) => NeighbourAddress::Inet(vip),
                IpAddr::V6(vip) => NeighbourAddress::Inet6(vip),
            };
            message
                .attributes
                .push(NeighbourAttribute::Destination(destination));

            handle
                .neighbours()
                .del(message)
                .execute()
                .await
                .with_context(|| {
                    format!("delete stale host vip neighbour {vip} on {host_ifname}")
                })?;
        }

        Ok(())
    }
}

/// Reconcile BPF programs for a network when VIP map access fails so pinned maps can be recreated.
async fn heal_lb_maps(
    bpf: &NetworkBpfManager,
    registry: &NetworkRegistry,
    network_id: Uuid,
) -> Result<()> {
    let Some(spec) = registry.get_spec(network_id)? else {
        bail!("network spec {network_id} missing while healing LB maps");
    };
    let mut attach_spec = spec.clone();
    if attach_spec.bpf_programs.is_empty() {
        attach_spec.bpf_programs = overlay_bpf_program_specs();
    }

    let attachment_ifnames = registry
        .list_attachments(Some(network_id))?
        .into_iter()
        .map(|attachment| crate::network::attachment::host_iface_name(attachment.id));
    let interfaces =
        NetworkInterfaceContext::new(network_id, bridge_name(network_id), vxlan_name(network_id))
            .with_attachment_host_ifnames(attachment_ifnames);
    bpf.ensure_network(&attach_spec, &interfaces).await
}
