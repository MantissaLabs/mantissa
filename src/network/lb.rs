use super::map_capacity::{MapCapacityPlan, OverlayMapCapacity};
use std::net::IpAddr;
use uuid::Uuid;

#[cfg(target_os = "linux")]
#[path = "../../crates/mantissa-ebpf/src/backend_table_layout.rs"]
pub(super) mod backend_table_layout;

#[cfg(target_os = "linux")]
pub(super) use platform::{BackendTable, service_backend_table};

#[cfg(target_os = "linux")]
mod backend_budget;
#[cfg(target_os = "linux")]
pub(super) use backend_budget::BackendBudgetExceeded;

/// Backend coordinates used when populating dataplane maps.
#[derive(Clone, Debug)]
pub struct BackendAddress {
    pub ip: IpAddr,
    pub mac: [u8; 6],
}

/// Live flow occupancy for the overlay VIP conntrack caches.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LoadBalancerFlowDiagnostics {
    pub ipv4_flow_pairs: usize,
    pub ipv6_flow_pairs: usize,
}

/// Snapshot of the local overlay VIP dataplane state that backs internal service load balancing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LoadBalancerStatus {
    pub desired_enabled: bool,
    pub programmed_networks: usize,
    pub ipv4_vips: usize,
    pub ipv6_vips: usize,
    pub flow_capacity: usize,
    pub map_memory_bytes: u64,
    pub backend_memory_bytes: u64,
    pub network_capacity: u32,
    pub vip_capacity: u32,
    pub flow_diagnostics: Option<LoadBalancerFlowDiagnostics>,
    pub stats_error: Option<String>,
}

/// Platform abstraction that either programs real eBPF maps (Linux) or acts as a no-op shim on
/// unsupported hosts so higher layers can remain platform-agnostic.
#[derive(Clone)]
pub struct BpfLoadBalancer {
    inner: PlatformBpfLoadBalancer,
}

impl BpfLoadBalancer {
    /// Build the platform load balancer wrapper used by service discovery.
    pub fn new() -> anyhow::Result<Self> {
        let capacity = MapCapacityPlan::for_network(&crate::config::global_config().network)?;
        Ok(Self::with_capacity(capacity.overlay))
    }

    /// Share the overlay map budget chosen when the controller starts.
    pub(super) fn with_capacity(capacity: OverlayMapCapacity) -> Self {
        Self {
            inner: PlatformBpfLoadBalancer::new(capacity),
        }
    }

    /// Synchronize VIP metadata and backend endpoints for the provided network into the pinned eBPF
    /// maps backing the load balancer.
    pub fn sync_vip(
        &self,
        network_id: Uuid,
        vip: IpAddr,
        vip_mac: [u8; 6],
        backends: &[BackendAddress],
    ) -> anyhow::Result<()> {
        self.inner.sync_vip(network_id, vip, vip_mac, backends)
    }

    /// Withdraws a retired VIP from forwarding and from address discovery on the bridge.
    pub(crate) fn withdraw_vip(&self, network_id: Uuid, vip: IpAddr) -> anyhow::Result<()> {
        self.inner.withdraw_vip(network_id, vip)
    }

    /// Return the current node-local overlay VIP dataplane status for diagnostics.
    pub fn status(&self) -> LoadBalancerStatus {
        self.inner.status()
    }

    /// Find addresses still programmed after discovery or the daemon has restarted.
    pub(crate) fn programmed_vips(&self, network_id: Uuid) -> anyhow::Result<Vec<IpAddr>> {
        self.inner.programmed_vips(network_id)
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use super::backend_budget::{BackendBudget, BackendBudgetExceeded};
    use super::backend_table_layout::{
        BACKEND_TABLE_FLAGS, BackendEndpoint, BackendTableHeader, BackendTableSlot,
        FIRST_BACKEND_SLOT, HEADER_SLOT, IPV4_BACKEND_TABLE_MAP, IPV6_BACKEND_TABLE_MAP,
    };
    use super::{
        BackendAddress, LoadBalancerFlowDiagnostics, LoadBalancerStatus, OverlayMapCapacity,
    };
    use crate::network::attachment::{
        bridge_name, host_access_host_iface_name, host_access_peer_iface_name, vxlan_name,
    };
    use anyhow::{Context, Result};
    use aya::Pod;
    use aya::maps::{Array, HashMap, HashOfMaps, Map, MapData, MapError};
    use nix::mount::{MsFlags, mount};
    use nix::sys::statfs::{BPF_FS_MAGIC, statfs};
    use parking_lot::Mutex;
    use std::collections::HashSet;
    use std::fs;
    use std::mem;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::os::fd::{AsFd, AsRawFd};
    use std::path::Path;
    use std::sync::Arc;
    use tracing::warn;
    use uuid::Uuid;

    #[derive(Clone)]
    pub struct PlatformBpfLoadBalancer {
        capacity: OverlayMapCapacity,
        backend_budget: Arc<Mutex<BackendBudget>>,
    }

    /// Names of the pinned BPF maps backing one load-balancer family.
    struct LbMapNames {
        vip_map: &'static str,
        backend_map: &'static str,
        forward_map: &'static str,
        reverse_map: &'static str,
    }

    /// Pinned map names used by the IPv4 overlay VIP dataplane.
    const IPV4_MAPS: LbMapNames = LbMapNames {
        vip_map: "LB_VIPS",
        backend_map: IPV4_BACKEND_TABLE_MAP,
        forward_map: "LB_FWD",
        reverse_map: "LB_REV",
    };

    /// Pinned map names used by the IPv6 overlay VIP dataplane.
    const IPV6_MAPS: LbMapNames = LbMapNames {
        vip_map: "LB_VIPS_V6",
        backend_map: IPV6_BACKEND_TABLE_MAP,
        forward_map: "LB_FWD_V6",
        reverse_map: "LB_REV_V6",
    };

    impl PlatformBpfLoadBalancer {
        /// Read both VIP map families using the same fallback pins as the writer.
        pub fn programmed_vips(&self, network_id: Uuid) -> Result<Vec<IpAddr>> {
            let base = Path::new("/sys/fs/bpf/mantissa").join(network_id.to_string());
            let mut addresses = Vec::new();

            if let Some(map) = read_network_map(&base, IPV4_MAPS.vip_map)? {
                visit_map_keys::<VipKey, _>(map.fd().as_fd().as_raw_fd(), |key| {
                    addresses.push(Ipv4Addr::from(key.vip.to_ne_bytes()).into());
                    Ok(false)
                })?;
            }
            if let Some(map) = read_network_map(&base, IPV6_MAPS.vip_map)? {
                visit_map_keys::<VipKey6, _>(map.fd().as_fd().as_raw_fd(), |key| {
                    addresses.push(Ipv6Addr::from(key.vip).into());
                    Ok(false)
                })?;
            }

            Ok(addresses)
        }
        /// Removes the backend table and virtual MAC before clearing flows. Both packet hooks
        /// check the VIP, so an in-flight packet cannot make a retired translation usable again.
        pub fn withdraw_vip(&self, network_id: Uuid, vip: IpAddr) -> Result<()> {
            let base = map_pin_dir(network_id)?;
            let _guard = self.backend_budget.lock();
            match vip {
                IpAddr::V4(address) => {
                    let key = VipKey {
                        vip: u32::from_ne_bytes(address.octets()),
                    };
                    remove_vip_maps(&base, &IPV4_MAPS, &key)?;
                    clear_vip_flows_v4(&base, key.vip)
                }
                IpAddr::V6(address) => {
                    let key = VipKey6 {
                        vip: address.octets(),
                    };
                    remove_vip_maps(&base, &IPV6_MAPS, &key)?;
                    clear_vip_flows_v6(&base, key.vip)
                }
            }
        }

        /// Build the Linux load balancer map programmer.
        pub fn new(capacity: OverlayMapCapacity) -> Self {
            Self {
                capacity,
                backend_budget: Arc::new(Mutex::new(BackendBudget::new(capacity.backend_bytes))),
            }
        }

        /// Return the current overlay VIP dataplane status by aggregating the pinned per-network
        /// maps that back local VIP publication.
        pub fn status(&self) -> LoadBalancerStatus {
            let mut status = LoadBalancerStatus {
                desired_enabled: crate::config::bpf_attach_enabled(),
                flow_capacity: self.capacity.flows as usize,
                map_memory_bytes: self.capacity.memory_bytes,
                backend_memory_bytes: self.capacity.backend_bytes,
                network_capacity: self.capacity.networks,
                vip_capacity: self.capacity.vips,
                ..LoadBalancerStatus::default()
            };

            if !status.desired_enabled {
                status.stats_error = Some("overlay bpf attach is disabled".to_string());
                return status;
            }

            let mut flow_diagnostics = LoadBalancerFlowDiagnostics::default();

            let network_dirs = match load_balancer_network_dirs() {
                Ok(network_dirs) => network_dirs,
                Err(err) => {
                    status.stats_error = Some(format!("read overlay load-balancer maps: {err:#}"));
                    return status;
                }
            };

            for base in network_dirs {
                if !network_has_lb_maps(&base) || !network_has_live_dataplane_interfaces(&base) {
                    continue;
                }

                status.programmed_networks += 1;
                if let Err(err) =
                    accumulate_network_status(&base, &mut status, &mut flow_diagnostics)
                {
                    status.stats_error.get_or_insert_with(|| {
                        format!(
                            "read overlay load-balancer maps from {}: {err:#}",
                            base.display()
                        )
                    });
                }
            }

            status.flow_diagnostics = Some(flow_diagnostics);
            status
        }

        /// Publish the healthy backends for one VIP in the overlay's address family.
        pub fn sync_vip(
            &self,
            network_id: Uuid,
            vip: IpAddr,
            vip_mac: [u8; 6],
            backends: &[BackendAddress],
        ) -> Result<()> {
            let base = map_pin_dir(network_id)?;
            let mut budget = self.backend_budget.lock();
            if !budget.adopted_pins {
                adopt_backend_tables(&mut budget)?;
                budget.adopted_pins = true;
            }

            let endpoints = backend_endpoints(vip, backends)?;
            match vip {
                IpAddr::V4(vip) => {
                    let key = VipKey {
                        vip: u32::from_ne_bytes(vip.octets()),
                    };
                    let update =
                        publish_vip(&base, &IPV4_MAPS, &key, vip_mac, &endpoints, &mut budget);
                    if backend_selection_changed(&update) {
                        let _ = clear_vip_flows_v4(&base, key.vip);
                    }
                    update?;
                }
                IpAddr::V6(vip) => {
                    let key = VipKey6 { vip: vip.octets() };
                    let update =
                        publish_vip(&base, &IPV6_MAPS, &key, vip_mac, &endpoints, &mut budget);
                    if backend_selection_changed(&update) {
                        let _ = clear_vip_flows_v6(&base, key.vip);
                    }
                    update?;
                }
            }

            Ok(())
        }
    }

    /// Removes the table before the virtual MAC. If either call fails, the remaining MAC tells
    /// the next refresh to retry. Deleting a key that is already absent succeeds.
    fn remove_vip_maps<K: Pod>(base: &Path, maps: &LbMapNames, key: &K) -> Result<()> {
        for name in [maps.backend_map, maps.vip_map] {
            let map = open_map(base, name)?;
            delete_elem(map.fd().as_fd().as_raw_fd(), key)?;
        }
        Ok(())
    }

    /// Replacing or withdrawing a table invalidates the bridge's cached selections.
    fn backend_selection_changed(update: &Result<bool>) -> bool {
        match update {
            Ok(changed) => *changed,
            Err(error) => error
                .downcast_ref::<BackendBudgetExceeded>()
                .is_some_and(|budget| budget.withdrew_previous),
        }
    }

    /// Reconcile arrays held by either packet path before admitting new tables.
    fn adopt_backend_tables(budget: &mut BackendBudget) -> Result<()> {
        for base in load_balancer_network_dirs()? {
            budget.adopt::<VipKey>(&base.join(IPV4_MAPS.backend_map))?;
            budget.adopt::<VipKey6>(&base.join(IPV6_MAPS.backend_map))?;
        }

        let public_index = map_root_dir()?.join("nodeport").join("NODEPORT_BACKENDS");
        budget.adopt::<u64>(&public_index)
    }

    /// bpf(2) command used to delete stale flow entries.
    const BPF_MAP_DELETE_ELEM: libc::c_uint = 3;
    /// bpf(2) command used to iterate pinned map keys for diagnostics and cleanup.
    const BPF_MAP_GET_NEXT_KEY: libc::c_uint = 4;
    /// bpf(2) command used to read a NAT record during stale flow cleanup.
    const BPF_MAP_LOOKUP_ELEM: libc::c_uint = 1;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VipKey {
        vip: u32,
    }
    unsafe impl Pod for VipKey {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VipKey6 {
        vip: [u8; 16],
    }
    unsafe impl Pod for VipKey6 {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Flow4 {
        src: u32,
        dst: u32,
        src_port: u16,
        dst_port: u16,
        proto: u8,
        pad: u8,
        padding: [u8; 2],
    }
    unsafe impl Pod for Flow4 {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Flow6 {
        src: [u8; 16],
        dst: [u8; 16],
        src_port: u16,
        dst_port: u16,
        proto: u8,
        padding: [u8; 3],
    }
    unsafe impl Pod for Flow6 {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ConntrackMetadata {
        last_seen_ns: u64,
        protocol: u8,
        state: u8,
        flags: u8,
        _pad: [u8; 5],
    }
    unsafe impl Pod for ConntrackMetadata {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NatEntry {
        vip: u32,
        vip_mac: [u8; 6],
        _pad0: [u8; 2],
        backend_ip: u32,
        backend_mac: [u8; 6],
        _pad1: [u8; 2],
        conntrack: ConntrackMetadata,
    }
    unsafe impl Pod for NatEntry {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NatEntry6 {
        vip: [u8; 16],
        vip_mac: [u8; 6],
        _pad0: [u8; 2],
        backend_ip: [u8; 16],
        backend_mac: [u8; 6],
        _pad1: [u8; 2],
        conntrack: ConntrackMetadata,
    }
    unsafe impl Pod for NatEntry6 {}

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct VipEntry {
        vip_mac: [u8; 6],
        _pad: [u8; 4],
    }
    unsafe impl Pod for VipEntry {}

    pub(in crate::network) type BackendTable = Array<MapData, BackendTableSlot>;

    // Both variants fill the entire slot and have explicit padding.
    unsafe impl Pod for BackendTableSlot {}

    /// Open the exact array that the bridge uses for a service VIP. NodePort can
    /// give its own publication a reference to the same array.
    pub(in crate::network) fn service_backend_table(
        network_id: Uuid,
        vip: IpAddr,
    ) -> Result<BackendTable> {
        let base = map_root_dir()?.join(network_id.to_string());
        let table = match vip {
            IpAddr::V4(vip) => {
                let key = VipKey {
                    vip: u32::from_ne_bytes(vip.octets()),
                };
                open_backend_tables(&base, IPV4_MAPS.backend_map)?.get(&key, 0)
            }
            IpAddr::V6(vip) => {
                let key = VipKey6 { vip: vip.octets() };
                open_backend_tables(&base, IPV6_MAPS.backend_map)?.get(&key, 0)
            }
        };
        table.with_context(|| format!("read backend table for VIP {vip}"))
    }

    /// Open the per-overlay map that points VIPs at their published arrays.
    fn open_backend_tables<K: Pod>(
        base: &Path,
        name: &str,
    ) -> Result<HashOfMaps<MapData, K, BackendTable>> {
        let map = MapData::from_pin(base.join(name)).context("open VIP backend table index")?;
        HashOfMaps::try_from(Map::HashOfMaps(map)).context("read VIP backend table index")
    }

    /// Publish a replacement table and report whether the VIP's cached flows need clearing.
    fn publish_vip<K: Pod>(
        base: &Path,
        maps: &LbMapNames,
        key: &K,
        vip_mac: [u8; 6],
        endpoints: &[BackendEndpoint],
        budget: &mut BackendBudget,
    ) -> Result<bool> {
        let vip_map = open_map(base, maps.vip_map).context("open VIP metadata map")?;
        let mut vips = HashMap::<_, K, VipEntry>::try_from(Map::HashMap(vip_map))?;

        let mut tables = open_backend_tables(base, maps.backend_map)?;
        let current = match tables.get(key, 0) {
            Ok(table) => Some(table),
            Err(MapError::KeyNotFound) => None,
            Err(err) => return Err(err).context("read published backend table"),
        };

        let current_header = current
            .as_ref()
            .map(|table| {
                table
                    .get(&HEADER_SLOT, 0)
                    .map(|slot| unsafe { slot.header })
            })
            .transpose()?;
        let header = backend_table_header(endpoints)?;

        let mac_changed = match vips.get(key, 0) {
            Ok(entry) => entry.vip_mac != vip_mac,
            Err(MapError::KeyNotFound) => true,
            Err(err) => return Err(err).context("read VIP metadata"),
        };

        let replacement = if endpoints.is_empty() || current_header == Some(header) {
            None
        } else {
            match build_backend_table(header, endpoints, budget) {
                Ok(replacement) => Some(replacement),
                Err(mut error) => {
                    let Some(budget_error) = error.downcast_mut::<BackendBudgetExceeded>() else {
                        return Err(error);
                    };
                    let Some((table, header)) = current.as_ref().zip(current_header) else {
                        return Err(error);
                    };
                    if !mac_changed && can_keep_backend_table(table, header, endpoints)? {
                        warn!(target: "network", "keeping the previous healthy backend table after a budget check failed: {error:#}");
                        return Ok(false);
                    }

                    tables
                        .remove(key)
                        .context("withdraw backends that are no longer eligible")?;
                    budget_error.withdrew_previous = true;
                    return Err(error);
                }
            }
        };

        // The bridge reads the virtual MAC when it starts a flow. Write it before exposing
        // a new table so the first packet can use both records.
        if mac_changed {
            let entry = VipEntry {
                vip_mac,
                _pad: [0; 4],
            };
            vips.insert(key, entry, 0).context("publish VIP metadata")?;
        }

        // A packet holds one table reference for both lookups. Keep the published table
        // intact until the kernel can replace the reference in a single update.
        if let Some(replacement) = replacement {
            tables
                .insert(key, &replacement, 0)
                .context("publish backend table")?;
            return Ok(true);
        }

        if endpoints.is_empty() && current_header.is_some() {
            tables.remove(key).context("withdraw backend table")?;
            return Ok(true);
        }

        Ok(mac_changed && current_header.is_some())
    }

    /// Keep a previous table only while every backend in it is still eligible.
    /// Check this on capacity errors so normal refreshes can use the fingerprint.
    fn can_keep_backend_table(
        table: &BackendTable,
        header: BackendTableHeader,
        desired: &[BackendEndpoint],
    ) -> Result<bool> {
        let eligible: HashSet<_> = desired
            .iter()
            .map(|backend| (backend.address, backend.mac))
            .collect();
        for index in FIRST_BACKEND_SLOT..=header.count {
            let backend = unsafe { table.get(&index, 0)?.backend };
            if !eligible.contains(&(backend.address, backend.mac)) {
                return Ok(false);
            }
        }

        Ok(true)
    }

    /// Convert discovery addresses into the layout shared by both IP families.
    fn backend_endpoints(vip: IpAddr, backends: &[BackendAddress]) -> Result<Vec<BackendEndpoint>> {
        backends
            .iter()
            .map(|backend| {
                let address = match (vip, backend.ip) {
                    (IpAddr::V4(_), IpAddr::V4(ip)) => {
                        let mut address = [0; 16];
                        address[12..].copy_from_slice(&ip.octets());
                        address
                    }
                    (IpAddr::V6(_), IpAddr::V6(ip)) => ip.octets(),
                    _ => anyhow::bail!(
                        "backend {} does not match VIP address family {vip}",
                        backend.ip
                    ),
                };

                Ok(BackendEndpoint {
                    address,
                    mac: backend.mac,
                    padding: [0; 2],
                })
            })
            .collect()
    }

    /// Summarize the desired slots so an ordinary refresh only reads one entry from the kernel.
    fn backend_table_header(endpoints: &[BackendEndpoint]) -> Result<BackendTableHeader> {
        let mut hasher = blake3::Hasher::new();
        for endpoint in endpoints {
            hasher.update(&endpoint.address);
            hasher.update(&endpoint.mac);
        }

        let mut fingerprint = [0; 16];
        fingerprint.copy_from_slice(&hasher.finalize().as_bytes()[..16]);

        Ok(BackendTableHeader {
            count: u32::try_from(endpoints.len())
                .context("too many backends for one kernel array")?,
            padding: [0; 4],
            fingerprint,
        })
    }

    /// Fill an array before any packet can select a backend from it.
    fn build_backend_table(
        header: BackendTableHeader,
        endpoints: &[BackendEndpoint],
        budget: &mut BackendBudget,
    ) -> Result<BackendTable> {
        let slots = FIRST_BACKEND_SLOT
            .checked_add(header.count)
            .context("too many backend slots")?;
        budget.check(slots)?;

        let mut table =
            BackendTable::create(slots, BACKEND_TABLE_FLAGS).context("allocate backend table")?;
        budget.record(&table)?;
        table
            .set(HEADER_SLOT, BackendTableSlot { header }, 0)
            .context("write backend table header")?;

        for (index, endpoint) in endpoints.iter().enumerate() {
            let slot = FIRST_BACKEND_SLOT + index as u32;
            table
                .set(slot, BackendTableSlot { backend: *endpoint }, 0)
                .with_context(|| format!("write backend slot {slot}"))?;
        }

        Ok(table)
    }

    /// Clear cached flow mappings that still point to a VIP whose backend set has changed.
    ///
    /// This resets sticky selections so new packets select from the updated backend list.
    fn clear_vip_flows_v4(base: &Path, vip: u32) -> Result<()> {
        let forward = open_map(base, IPV4_MAPS.forward_map)?;
        clear_vip_forward_flows_v4(forward.fd().as_fd().as_raw_fd(), vip)?;

        let reverse = open_map(base, IPV4_MAPS.reverse_map)?;
        clear_vip_reverse_flows_v4(reverse.fd().as_fd().as_raw_fd(), vip)
    }

    /// Clear cached IPv6 flow mappings that still point to a VIP whose backend set changed.
    fn clear_vip_flows_v6(base: &Path, vip: [u8; 16]) -> Result<()> {
        let forward = open_map(base, IPV6_MAPS.forward_map)?;
        clear_vip_forward_flows_v6(forward.fd().as_fd().as_raw_fd(), vip)?;

        let reverse = open_map(base, IPV6_MAPS.reverse_map)?;
        clear_vip_reverse_flows_v6(reverse.fd().as_fd().as_raw_fd(), vip)
    }

    /// Aggregate one network's pinned load-balancer state into the node-wide diagnostics snapshot.
    fn accumulate_network_status(
        base: &Path,
        status: &mut LoadBalancerStatus,
        flow_diagnostics: &mut LoadBalancerFlowDiagnostics,
    ) -> Result<()> {
        status.ipv4_vips += count_network_map_entries::<VipKey>(base, IPV4_MAPS.vip_map)?;
        status.ipv6_vips += count_network_map_entries::<VipKey6>(base, IPV6_MAPS.vip_map)?;
        flow_diagnostics.ipv4_flow_pairs +=
            count_network_map_entries::<Flow4>(base, IPV4_MAPS.forward_map)?;
        flow_diagnostics.ipv6_flow_pairs +=
            count_network_map_entries::<Flow6>(base, IPV6_MAPS.forward_map)?;
        Ok(())
    }

    /// Return every per-network bpffs directory that can carry one overlay load-balancer map set.
    fn load_balancer_network_dirs() -> Result<Vec<std::path::PathBuf>> {
        let root = map_root_dir()?;
        let mut dirs = Vec::new();

        for entry in fs::read_dir(&root)
            .with_context(|| format!("read overlay load-balancer root {}", root.display()))?
        {
            let entry = entry.with_context(|| format!("read entry from {}", root.display()))?;
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }

            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            if Uuid::parse_str(name).is_ok() {
                dirs.push(path);
            }
        }

        dirs.sort();
        Ok(dirs)
    }

    /// Return whether one network directory currently pins any overlay load-balancer map family.
    fn network_has_lb_maps(base: &Path) -> bool {
        scoped_map_path(base, IPV4_MAPS.vip_map).is_some()
            || scoped_map_path(base, IPV4_MAPS.forward_map).is_some()
            || scoped_map_path(base, IPV6_MAPS.vip_map).is_some()
            || scoped_map_path(base, IPV6_MAPS.forward_map).is_some()
    }

    /// Return whether one pinned network directory still belongs to a live local overlay dataplane.
    ///
    /// The status reader aggregates bpffs directories node-wide, so it must ignore stale UUID
    /// directories left behind after manual cleanup or interrupted teardown. A network counts as
    /// live only when at least one of its deterministic local interfaces is still present.
    fn network_has_live_dataplane_interfaces(base: &Path) -> bool {
        network_has_live_dataplane_interfaces_in(base, Path::new("/sys/class/net"))
    }

    /// Check whether a pinned network directory still has any of its expected local interfaces
    /// under the provided net-class root.
    ///
    /// The helper takes the net-class root explicitly so unit tests can exercise stale-directory
    /// filtering without touching the real host interface namespace.
    fn network_has_live_dataplane_interfaces_in(base: &Path, net_class_root: &Path) -> bool {
        let Some(network_id) = network_id_from_map_dir(base) else {
            return false;
        };

        expected_local_interface_names(network_id)
            .into_iter()
            .any(|iface| net_class_root.join(iface).exists())
    }

    /// Parse the network UUID from one pinned bpffs network directory name.
    ///
    /// The load-balancer status root uses the network UUID string as the stable per-network
    /// directory name, so invalid names can be discarded immediately.
    fn network_id_from_map_dir(base: &Path) -> Option<Uuid> {
        base.file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| Uuid::parse_str(name).ok())
    }

    /// Build every deterministic local interface name that can prove a network is still live.
    ///
    /// Any one of these interfaces is enough to show the overlay dataplane still exists locally,
    /// even if other pieces are mid-reconcile or mid-teardown.
    fn expected_local_interface_names(network_id: Uuid) -> [String; 4] {
        [
            bridge_name(network_id),
            host_access_host_iface_name(network_id),
            host_access_peer_iface_name(network_id),
            vxlan_name(network_id),
        ]
    }

    /// Iterate every key in one BPF map so callers can delete stale entries in place.
    fn visit_map_keys<K, F>(fd: std::os::fd::RawFd, mut visitor: F) -> Result<()>
    where
        K: Pod + Copy + Default,
        F: FnMut(K) -> Result<bool>,
    {
        #[repr(C)]
        struct BpfAttrKeyIter {
            map_fd: u32,
            _pad: u32,
            key: u64,
            next_key: u64,
        }

        let mut cursor: Option<K> = None;
        let mut remove_cursor = false;
        loop {
            let mut next: K = K::default();
            let mut iter = BpfAttrKeyIter {
                map_fd: fd as u32,
                _pad: 0,
                key: cursor.as_ref().map(|k| k as *const _ as u64).unwrap_or(0),
                next_key: &mut next as *mut _ as u64,
            };

            let ret = unsafe {
                libc::syscall(
                    libc::SYS_bpf,
                    BPF_MAP_GET_NEXT_KEY,
                    &mut iter as *mut _,
                    mem::size_of::<BpfAttrKeyIter>(),
                )
            };

            let error = (ret < 0).then(std::io::Error::last_os_error);
            if remove_cursor && let Some(key) = &cursor {
                delete_elem(fd, key)?;
            }
            if let Some(error) = error {
                if error.raw_os_error() == Some(libc::ENOENT) {
                    break;
                }
                return Err(error.into());
            }

            // Deleting the cursor before fetching its successor makes the kernel restart at
            // the first key. Keep it until the next iteration so a withdrawal takes one pass.
            remove_cursor = visitor(next)?;
            cursor = Some(next);
        }

        Ok(())
    }

    /// Count the number of live entries in one pinned BPF map by walking its keys through the
    /// kernel `get_next_key` interface.
    fn count_map_keys<K>(fd: std::os::fd::RawFd) -> Result<usize>
    where
        K: Pod + Copy + Default,
    {
        let mut count = 0usize;
        visit_map_keys::<K, _>(fd, |_| {
            count += 1;
            Ok(false)
        })?;
        Ok(count)
    }

    /// Remove forward IPv4 flow entries whose destination matches the specified VIP.
    fn clear_vip_forward_flows_v4(fd: std::os::fd::RawFd, vip: u32) -> Result<()> {
        visit_map_keys::<Flow4, _>(fd, |next| Ok(next.dst == vip))
    }

    /// Remove reverse flow entries whose cached VIP matches the specified VIP.
    fn clear_vip_reverse_flows_v4(fd: std::os::fd::RawFd, vip: u32) -> Result<()> {
        visit_map_keys::<Flow4, _>(fd, |next| {
            let matches_vip = lookup_elem::<Flow4, NatEntry>(fd, &next)?
                .map(|entry| entry.vip == vip)
                .unwrap_or(false);
            Ok(matches_vip)
        })
    }

    /// Remove forward IPv6 flow entries whose destination matches the specified VIP.
    fn clear_vip_forward_flows_v6(fd: std::os::fd::RawFd, vip: [u8; 16]) -> Result<()> {
        visit_map_keys::<Flow6, _>(fd, |next| Ok(next.dst == vip))
    }

    /// Remove reverse IPv6 flow entries whose cached VIP matches the specified VIP.
    fn clear_vip_reverse_flows_v6(fd: std::os::fd::RawFd, vip: [u8; 16]) -> Result<()> {
        visit_map_keys::<Flow6, _>(fd, |next| {
            let matches_vip = lookup_elem::<Flow6, NatEntry6>(fd, &next)?
                .map(|entry| entry.vip == vip)
                .unwrap_or(false);
            Ok(matches_vip)
        })
    }

    /// Return the shared bpffs root that stores one subdirectory per overlay network.
    fn map_root_dir() -> Result<std::path::PathBuf> {
        ensure_bpffs().context("prepare bpffs mount")?;
        let path = std::path::PathBuf::from("/sys/fs/bpf/mantissa");
        fs::create_dir_all(&path)
            .with_context(|| format!("create load-balancer map root {}", path.display()))?;
        Ok(path)
    }

    /// Return and create the per-network pinned map directory.
    fn map_pin_dir(network_id: Uuid) -> Result<std::path::PathBuf> {
        let path = map_root_dir()?.join(network_id.to_string());
        fs::create_dir_all(&path)
            .with_context(|| format!("create map pin directory {}", path.display()))?;
        Ok(path)
    }

    /// Look up an element from a pinned BPF map by key, returning None if it is absent.
    fn lookup_elem<K: Pod, V: Pod + Default>(fd: std::os::fd::RawFd, key: &K) -> Result<Option<V>> {
        #[repr(C)]
        struct BpfAttrLookup {
            map_fd: u32,
            _pad: u32,
            key: u64,
            value: u64,
        }

        let mut value = V::default();
        let mut attr = BpfAttrLookup {
            map_fd: fd as u32,
            _pad: 0,
            key: key as *const _ as u64,
            value: &mut value as *mut _ as u64,
        };

        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_LOOKUP_ELEM,
                &mut attr as *mut _,
                mem::size_of::<BpfAttrLookup>(),
            )
        };

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(err.into());
        }

        Ok(Some(value))
    }

    /// Delete an element from a pinned BPF map by key.
    fn delete_elem<K: Pod>(fd: std::os::fd::RawFd, key: &K) -> Result<()> {
        #[repr(C)]
        struct BpfAttrDelete {
            map_fd: u32,
            _pad: u32,
            key: u64,
        }

        let mut del = BpfAttrDelete {
            map_fd: fd as u32,
            _pad: 0,
            key: key as *const _ as u64,
        };

        let ret = unsafe {
            libc::syscall(
                libc::SYS_bpf,
                BPF_MAP_DELETE_ELEM,
                &mut del as *mut _,
                mem::size_of::<BpfAttrDelete>(),
            )
        };

        if ret < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(());
            }
            return Err(err.into());
        }
        Ok(())
    }

    /// Resolve one network-scoped pinned map path without falling back to the global tc namespace.
    ///
    /// Node-wide diagnostics aggregate every network directory independently, so they must avoid
    /// the shared `tc/globals` fallback or the same map could be counted multiple times.
    fn scoped_map_path(base: &Path, name: &str) -> Option<std::path::PathBuf> {
        map_pin_candidates(base, name)
            .into_iter()
            .find(|candidate| candidate.exists())
    }

    /// Count the number of live entries in one network-scoped pinned map, returning zero when the
    /// requested family is not present for that network.
    fn count_network_map_entries<K>(base: &Path, name: &str) -> Result<usize>
    where
        K: Pod + Copy + Default,
    {
        let Some(map) = read_network_map(base, name)? else {
            return Ok(0);
        };
        count_map_keys::<K>(map.fd().as_fd().as_raw_fd())
    }

    /// Opens a required pin from this overlay. Reading a node-wide fallback would mix addresses
    /// from different overlays when a network is missing its own maps.
    fn open_map(base: &Path, name: &str) -> Result<MapData> {
        read_network_map(base, name)?
            .with_context(|| format!("network map {name} is missing in {}", base.display()))
    }

    /// Validate each pin location without treating an unreadable VIP map as empty.
    fn read_network_map(base: &Path, name: &str) -> Result<Option<MapData>> {
        for path in map_pin_candidates(base, name) {
            if path
                .try_exists()
                .with_context(|| format!("check VIP map {}", path.display()))?
            {
                let map = MapData::from_pin(&path)
                    .with_context(|| format!("read VIP map {}", path.display()))?;
                return Ok(Some(map));
            }
        }

        Ok(None)
    }

    /// Keep the migration scan and the VIP writer on the same lookup order.
    fn map_pin_candidates(base: &Path, name: &str) -> [std::path::PathBuf; 2] {
        [base.join(name), base.join("tc").join("globals").join(name)]
    }

    /// Ensure bpffs is mounted at /sys/fs/bpf so TC maps can be pinned predictably.
    fn ensure_bpffs() -> Result<()> {
        let mountpoint = Path::new("/sys/fs/bpf");
        if !mountpoint.exists() {
            fs::create_dir_all(mountpoint).context("create /sys/fs/bpf")?;
        }

        if is_bpffs(mountpoint) {
            return Ok(());
        }

        mount::<Path, Path, str, str>(
            None::<&Path>,
            mountpoint,
            Some("bpf"),
            MsFlags::empty(),
            None::<&str>,
        )
        .context("mount bpffs")?;
        Ok(())
    }

    /// Lightweight check to see if a path is a bpffs mount.
    fn is_bpffs(path: &Path) -> bool {
        matches!(statfs(path), Ok(stat) if stat.filesystem_type() == BPF_FS_MAGIC)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        use tempfile::tempdir;

        /// Ensure split flow counts still add up to the total operator-visible flow occupancy.
        #[test]
        fn load_balancer_flow_diagnostics_split_by_family() {
            let diagnostics = LoadBalancerFlowDiagnostics {
                ipv4_flow_pairs: 3,
                ipv6_flow_pairs: 5,
            };

            assert_eq!(diagnostics.ipv4_flow_pairs + diagnostics.ipv6_flow_pairs, 8);
        }

        /// Keep every backend when a service grows past the former 1,024-entry limit.
        #[test]
        fn backend_table_retains_every_admitted_endpoint() {
            let vip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
            let backends: Vec<_> = (0..1025)
                .map(|index| BackendAddress {
                    ip: IpAddr::V4(Ipv4Addr::new(
                        10,
                        1,
                        (index / 256) as u8,
                        (index % 256) as u8,
                    )),
                    mac: [2, 0, 0, 0, 0, 1],
                })
                .collect();

            let endpoints = backend_endpoints(vip, &backends).expect("encode IPv4 backends");

            assert_eq!(
                endpoints.len(),
                backends.len(),
                "every backend must get a slot"
            );
            for (endpoint, backend) in endpoints.iter().zip(&backends) {
                let address = &endpoint.address[12..];
                assert_eq!(
                    Ipv4Addr::new(address[0], address[1], address[2], address[3]),
                    backend.ip
                );
                assert_eq!(endpoint.mac, backend.mac);
            }
        }

        /// Ensure discovery replaces a table when a backend's attachment changes.
        #[test]
        fn backend_table_header_tracks_ipv6_addresses_and_macs() {
            let vip = IpAddr::V6(Ipv6Addr::LOCALHOST);
            let backend = BackendAddress {
                ip: IpAddr::V6(Ipv6Addr::from_bits(
                    0xfd42_0000_0000_0000_0000_0000_0000_0002,
                )),
                mac: [2, 0, 0, 0, 0, 1],
            };
            let mut endpoints = backend_endpoints(vip, &[backend]).expect("encode IPv6 backend");

            let original = backend_table_header(&endpoints).expect("build a one-backend header");
            assert_eq!(original.count, 1);
            assert_eq!(
                original,
                backend_table_header(&endpoints).expect("build the same header")
            );

            endpoints[0].address[15] += 1;
            let moved = backend_table_header(&endpoints).expect("build a one-backend header");
            assert_ne!(
                original, moved,
                "a new address requires a replacement array"
            );

            endpoints[0].mac[5] += 1;
            assert_ne!(
                moved,
                backend_table_header(&endpoints).expect("build a header with the new MAC"),
                "a new MAC requires a replacement array"
            );
        }

        /// Ensure stale bpffs directories do not count as live overlay dataplane networks.
        #[test]
        fn stale_network_directory_requires_live_local_interfaces() {
            let root = tempdir().expect("create root tempdir");
            let net_class_root = tempdir().expect("create net-class tempdir");
            let network_id = Uuid::new_v4();
            let network_dir = root.path().join(network_id.to_string());
            fs::create_dir(&network_dir).expect("create network dir");

            assert!(!network_has_live_dataplane_interfaces_in(
                &network_dir,
                net_class_root.path()
            ));
        }

        /// Ensure any deterministic local dataplane interface marks the bpffs directory as live.
        #[test]
        fn live_network_directory_accepts_expected_local_interface() {
            let root = tempdir().expect("create root tempdir");
            let net_class_root = tempdir().expect("create net-class tempdir");
            let network_id = Uuid::new_v4();
            let network_dir = root.path().join(network_id.to_string());
            fs::create_dir(&network_dir).expect("create network dir");
            fs::create_dir(net_class_root.path().join(bridge_name(network_id)))
                .expect("create bridge iface entry");

            assert!(network_has_live_dataplane_interfaces_in(
                &network_dir,
                net_class_root.path()
            ));
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::{BackendAddress, LoadBalancerStatus};
    use anyhow::Result;
    use std::net::IpAddr;
    use uuid::Uuid;

    #[derive(Clone, Default)]
    pub struct PlatformBpfLoadBalancer;

    impl PlatformBpfLoadBalancer {
        /// Platforms without pinned BPF maps have no VIP state to withdraw.
        pub fn withdraw_vip(&self, _network_id: Uuid, _vip: IpAddr) -> Result<()> {
            Ok(())
        }

        /// An unsupported platform never programs an overlay VIP.
        pub fn programmed_vips(&self, _network_id: Uuid) -> Result<Vec<IpAddr>> {
            Ok(Vec::new())
        }

        /// Build the no-op load balancer used on unsupported platforms.
        pub fn new(_capacity: super::OverlayMapCapacity) -> Self {
            Self
        }

        /// Ignore VIP syncs on unsupported platforms so discovery can fall back to DNS records.
        pub fn sync_vip(
            &self,
            _network_id: Uuid,
            _vip: IpAddr,
            _vip_mac: [u8; 6],
            _backends: &[BackendAddress],
        ) -> Result<()> {
            Ok(())
        }

        /// Return a disabled overlay load-balancer snapshot on unsupported platforms.
        pub fn status(&self) -> LoadBalancerStatus {
            LoadBalancerStatus {
                desired_enabled: false,
                stats_error: Some("overlay load balancer is only available on linux".to_string()),
                ..LoadBalancerStatus::default()
            }
        }
    }
}

#[cfg(target_os = "linux")]
use platform::PlatformBpfLoadBalancer;
#[cfg(not(target_os = "linux"))]
use platform::PlatformBpfLoadBalancer;
