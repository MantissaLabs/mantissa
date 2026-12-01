use anyhow::{Context, Result, ensure};

use crate::config::NetworkConfig;

#[cfg(target_os = "linux")]
mod memory;

const KIB: u64 = 1024;
const MIB: u64 = 1024 * KIB;

// Full maps on Linux 6.12 charged about 2.4 KiB per public slot, including
// four reverse records and four port pages. Allow for allocator headroom,
// pressure records and a change in hash bucket size.
pub(crate) const PUBLIC_FLOW_SLOT_BYTES: u64 = 4 * KIB;
const PUBLIC_FIXED_BYTES: u64 = 16 * MIB;

// Include both public sockets and their index entries during a replacement.
const PUBLIC_SELECTOR_BYTES: u64 = 16 * KIB;

// A populated trie on Linux 6.12 charged 144 bytes per prefix, including
// internal nodes. Leave room for allocator overhead and nodes awaiting release.
const SOURCE_PREFIX_BYTES: u64 = 256;
const PUBLIC_ENDPOINT_BYTES: u64 = 8 * KIB;

// The IPv6 cache pair charged about 314 bytes per slot. IPv4 uses smaller
// keys and values. Use the same budget for both families.
const OVERLAY_FLOW_SLOT_BYTES: u64 = 512;
const OVERLAY_VIP_BYTES: u64 = 256;
const OVERLAY_FIXED_BYTES: u64 = 128 * KIB;
const OVERLAYS_PER_NODE_FOR_SIZING: u64 = 128;
const MIN_OVERLAY_MAP_BYTES: u64 = 256 * KIB;

// Reverse maps use four slots for every client slot. Keep the bucket count
// representable after Linux rounds the number of hash entries up.
const MAX_PUBLIC_FLOWS: u32 = 1 << 28;
const MAX_HASH_ENTRIES: u32 = 1 << 30;

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct MapCapacityPlan {
    pub(crate) public: PublicMapCapacity,
    pub(crate) overlay: OverlayMapCapacity,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PublicMapCapacity {
    pub(crate) memory_bytes: u64,
    pub(crate) flows: u32,
    pub(crate) selectors: u32,
    pub(crate) endpoints: u32,
    pub(crate) source_prefixes: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct OverlayMapCapacity {
    pub(crate) memory_bytes: u64,
    pub(crate) backend_bytes: u64,
    pub(crate) flows: u32,
    pub(crate) vips: u32,
    pub(crate) networks: u32,
}

impl MapCapacityPlan {
    /// Resolve capacities once at startup so the loader and scheduler use the
    /// same memory estimate throughout the life of the daemon.
    pub(crate) fn for_network(config: &NetworkConfig) -> Result<Self> {
        #[cfg(target_os = "linux")]
        if config.bpf.attach {
            let available_bytes = memory::available_bytes()?;
            let plan = Self::resolve(config, available_bytes)?;
            tracing::debug!(
                target: "network",
                available_bytes,
                public_bytes = plan.public.memory_bytes,
                public_flows = plan.public.flows,
                overlay_bytes = plan.overlay.memory_bytes,
                overlay_flows = plan.overlay.flows,
                "sized network eBPF maps"
            );
            return Ok(plan);
        }

        let _ = config;
        Ok(Self::default())
    }

    /// Keep a separate reserve for overlay maps so a busy public service
    /// cannot take the memory needed to bring up another overlay.
    #[cfg(any(target_os = "linux", test))]
    fn resolve(config: &NetworkConfig, available_bytes: u64) -> Result<Self> {
        let budget = available_bytes / 16;
        let public_budget = budget * 3 / 4;

        let overlay = if config.bpf.attach {
            let overlay_budget = if config.nodeport.enabled {
                budget - public_budget
            } else {
                budget
            };
            OverlayMapCapacity::resolve(config, overlay_budget)?
        } else {
            OverlayMapCapacity::default()
        };
        let public = if config.nodeport.enabled && config.bpf.attach {
            PublicMapCapacity::resolve(config, public_budget, overlay.networks)?
        } else {
            PublicMapCapacity::default()
        };

        Ok(Self { public, overlay })
    }

    /// Reserve these bytes once, before the scheduler turns free memory into slots.
    pub(crate) fn reserved_bytes(self) -> u64 {
        self.public.memory_bytes + self.overlay.memory_bytes
    }
}

impl PublicMapCapacity {
    /// Size the shared flow maps after reserving memory for public sockets and
    /// private endpoints. An explicit limit is checked against the same budget.
    #[cfg(any(target_os = "linux", test))]
    fn resolve(config: &NetworkConfig, memory_bytes: u64, overlays: u32) -> Result<Self> {
        let available = memory_bytes
            .checked_sub(PUBLIC_FIXED_BYTES)
            .context("insufficient memory for the NodePort maps")?;
        let publication_bytes = available / 4;
        let endpoints = entries(
            "network.nodeport.host_capacity",
            config.nodeport.host_capacity,
            (publication_bytes / 4 / PUBLIC_ENDPOINT_BYTES).min(u64::from(overlays)),
            MAX_HASH_ENTRIES,
        )?;
        let selector_and_policy_bytes = publication_bytes * 3 / 4;
        let policy_bytes = selector_and_policy_bytes / 2;
        let selectors = entries(
            "network.nodeport.vip_capacity",
            config.nodeport.vip_capacity,
            (selector_and_policy_bytes - policy_bytes) / PUBLIC_SELECTOR_BYTES,
            MAX_HASH_ENTRIES / 2,
        )?;
        let source_prefixes = entries(
            "NodePort source prefix capacity",
            None,
            policy_bytes / SOURCE_PREFIX_BYTES,
            MAX_HASH_ENTRIES,
        )?;

        let publication_reserve = u64::from(selectors) * PUBLIC_SELECTOR_BYTES
            + u64::from(endpoints) * PUBLIC_ENDPOINT_BYTES
            + u64::from(source_prefixes) * SOURCE_PREFIX_BYTES;
        let flow_bytes = available
            .checked_sub(publication_reserve)
            .context("NodePort socket and endpoint limits exceed the map memory budget")?;
        let flows = entries(
            "network.nodeport.flow_capacity",
            config.nodeport.flow_capacity,
            flow_bytes / PUBLIC_FLOW_SLOT_BYTES,
            MAX_PUBLIC_FLOWS,
        )?;
        ensure!(
            u64::from(flows) * PUBLIC_FLOW_SLOT_BYTES <= flow_bytes,
            "network.nodeport.flow_capacity {flows} exceeds the memory budget of {flow_bytes} bytes for public flows"
        );

        Ok(Self {
            memory_bytes,
            flows,
            selectors,
            endpoints,
            source_prefixes,
        })
    }
}

impl OverlayMapCapacity {
    /// Reserve map space per attached overlay. Backend tables have their own
    /// shared budget because a single VIP can have many backends.
    #[cfg(any(target_os = "linux", test))]
    fn resolve(config: &NetworkConfig, memory_bytes: u64) -> Result<Self> {
        let backend_bytes = memory_bytes / 2;
        let maps_bytes = memory_bytes - backend_bytes;
        let per_network = (maps_bytes / OVERLAYS_PER_NODE_FOR_SIZING)
            .max(MIN_OVERLAY_MAP_BYTES)
            .min(maps_bytes);
        let entries_bytes = per_network
            .checked_sub(OVERLAY_FIXED_BYTES)
            .context("insufficient memory for the overlay load-balancer maps")?;

        let vips = entries(
            "overlay VIP capacity",
            None,
            entries_bytes / 4 / OVERLAY_VIP_BYTES,
            MAX_HASH_ENTRIES,
        )?;
        let flows = entries(
            "network.bpf.overlay_flow_capacity",
            config.bpf.overlay_flow_capacity,
            entries_bytes * 3 / 4 / OVERLAY_FLOW_SLOT_BYTES,
            MAX_HASH_ENTRIES,
        )?;
        let bytes = OVERLAY_FIXED_BYTES
            + u64::from(flows) * OVERLAY_FLOW_SLOT_BYTES
            + u64::from(vips) * OVERLAY_VIP_BYTES;
        ensure!(
            bytes <= maps_bytes,
            "network.bpf.overlay_flow_capacity {flows} exceeds the overlay map memory budget of {maps_bytes} bytes"
        );

        let networks = u32::try_from(maps_bytes / bytes).unwrap_or(u32::MAX);
        Ok(Self {
            memory_bytes,
            backend_bytes,
            flows,
            vips,
            networks,
        })
    }
}

/// Convert the allowance into a kernel map entry count. Automatic sizing can
/// use only the kernel's supported range. Explicit settings must fit it.
#[cfg(any(target_os = "linux", test))]
fn entries(name: &str, limit: Option<usize>, automatic: u64, maximum: u32) -> Result<u32> {
    let count = match limit {
        Some(limit) => {
            u32::try_from(limit).with_context(|| format!("{name} exceeds {maximum} entries"))?
        }
        None => automatic.min(u64::from(maximum)) as u32,
    };
    ensure!(count > 0, "{name} needs at least one entry");
    ensure!(count <= maximum, "{name} exceeds {maximum} entries");
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same configuration gives a small daemon a lower memory reserve
    /// while leaving room for the qualification workload on the reference node.
    #[test]
    fn map_budgets_scale_with_effective_memory() -> Result<()> {
        let config = NetworkConfig::default();
        let small = MapCapacityPlan::resolve(&config, 512 * MIB)?;
        let reference = MapCapacityPlan::resolve(&config, 16 * 1024 * MIB)?;

        assert!(small.public.flows < reference.public.flows);
        assert!(reference.public.flows >= 100_000);
        assert!(small.public.source_prefixes >= 2 * 96);
        assert!(small.public.source_prefixes < reference.public.source_prefixes);
        assert_eq!(small.reserved_bytes(), 32 * MIB);
        assert_eq!(reference.reserved_bytes(), 1024 * MIB);
        assert!(small.overlay.networks < reference.overlay.networks);
        Ok(())
    }

    /// Explicit limits still set the map size and fail when they cannot fit.
    #[test]
    fn explicit_flow_limit_must_fit_the_node_budget() -> Result<()> {
        let mut config = NetworkConfig::default();
        config.nodeport.flow_capacity = Some(2);
        let plan = MapCapacityPlan::resolve(&config, 512 * MIB)?;
        assert_eq!(plan.public.flows, 2);

        config.nodeport.flow_capacity = Some(100_000);
        let error =
            MapCapacityPlan::resolve(&config, 512 * MIB).expect_err("reject an oversized map");
        assert!(error.to_string().contains("network.nodeport.flow_capacity"));

        config.nodeport.flow_capacity = Some(usize::MAX);
        assert!(MapCapacityPlan::resolve(&config, 512 * MIB).is_err());
        Ok(())
    }
}
