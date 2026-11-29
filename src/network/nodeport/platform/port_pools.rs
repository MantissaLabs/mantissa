use super::public_sockets::{PublicSockets, bind_reservation_socket};
use super::{NodePortProtocol, NodePortPublishedMapping, NodePortSelector, host_access_ip};
use crate::network::nodeport::flow_keys::{PORT_REUSE_NS, PORTS_PER_POOL, PortPool, PortPoolKey};
use anyhow::{Context, Result, anyhow};
use aya::maps::{HashMap as BpfHashMap, MapData};
use aya::{Ebpf, Pod};
use socket2::Socket;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub(super) const POOL_MAP_NAME: &str = "NODEPORT_PORT_POOLS";

/// Check the pinned pool map for ports from the previous attachment. The manager uses this
/// information to delay fresh binds after a restart, when replies from old flows may still arrive.
pub(super) fn previous_pools_exist(root: &Path) -> Result<bool> {
    if !root.join(POOL_MAP_NAME).exists() {
        return Ok(false);
    }
    let data = super::open_map(root, POOL_MAP_NAME)?;
    let pools = BpfHashMap::<_, PortPoolKey, PortPool>::try_from(aya::maps::Map::HashMap(data))?;
    Ok(pools.keys().next().transpose()?.is_some())
}

// These layouts are shared with eBPF and contain only integers and explicit padding.
unsafe impl Pod for PortPoolKey {}
unsafe impl Pod for PortPool {}

/// Owns the bound sockets on each overlay's host-access address. The packet hooks only
/// allocate ports from published pools, where every port has an exclusive kernel bind.
pub(super) struct PortPools {
    map: BpfHashMap<MapData, PortPoolKey, PortPool>,
    held: HashMap<PortPoolKey, HeldPool>,
}

struct HeldPool {
    _sockets: Vec<Socket>,
    address: IpAddr,
    release_after: Option<Instant>,
}

impl PortPools {
    /// Take the ingress map used to offer bound ports to new flows on this attachment.
    pub(super) fn open(ingress: &mut Ebpf) -> Result<Self> {
        let map = ingress
            .take_map(POOL_MAP_NAME)
            .context("find the NodePort translated port map")?;
        Ok(Self {
            map: map
                .try_into()
                .context("open the NodePort translated port map")?,
            held: HashMap::new(),
        })
    }

    /// Reserve one pool per overlay, address family, and transport used by these publications.
    /// Keep existing binds across refreshes so ongoing flows can keep using their assigned ports.
    pub(super) async fn prepare(
        &mut self,
        network_id: Uuid,
        mappings: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        reservations: &mut PublicSockets,
    ) -> Result<()> {
        let mut addresses = HashMap::new();
        for (&selector, mapping) in mappings {
            let family = super::NodePortIpFamily::from_ip(mapping.vip);
            let key = PortPoolKey {
                overlay_ifindex: mapping.overlay_ifindex,
                protocol: selector.protocol.number(),
                family: if mapping.vip.is_ipv4() { 4 } else { 6 },
                padding: [0; 2],
            };
            let address = match addresses.get(&family) {
                Some(&address) => address,
                None => {
                    let address = host_access_ip(network_id, family).await?;
                    addresses.insert(family, address);
                    address
                }
            };
            if let Some(held) = self.held.get_mut(&key) {
                anyhow::ensure!(
                    address == held.address,
                    "host-access address changed while NodePort source ports are held"
                );
                held.release_after = None;
                continue;
            }

            let (pool, sockets) = reserve_pool(address, selector.protocol, reservations)?;
            self.map
                .insert(key, pool, 0)
                .context("publish held NodePort source ports")?;
            self.held.insert(
                key,
                HeldPool {
                    _sockets: sockets,
                    address,
                    release_after: None,
                },
            );
        }

        Ok(())
    }

    /// Start the reuse delay on an overlay with no remaining publications. While the attachment
    /// stays active, the held sockets keep late replies away from other host processes.
    pub(super) fn withdraw(&mut self, overlay_ifindex: u32) {
        let release_after = Instant::now() + Duration::from_nanos(PORT_REUSE_NS);
        for (key, pool) in &mut self.held {
            if key.overlay_ifindex == overlay_ifindex && pool.release_after.is_none() {
                pool.release_after = Some(release_after);
            }
        }
    }

    /// Unpublish withdrawn pools whose reuse delay has passed before releasing their sockets.
    /// This keeps new flows from selecting a port after its kernel bind is gone.
    pub(super) fn reap(&mut self) -> Result<()> {
        let now = Instant::now();
        let expired = self
            .held
            .iter()
            .filter_map(|(&key, pool)| {
                pool.release_after
                    .filter(|deadline| now >= *deadline)
                    .map(|_| key)
            })
            .collect::<Vec<_>>();
        for key in expired {
            self.map
                .remove(&key)
                .context("remove the withdrawn NodePort port pool")?;
            self.held.remove(&key);
        }
        Ok(())
    }
}

/// Bind ephemeral ports so the kernel excludes ports already held by host applications.
/// Register each socket before publishing the pool so the reply hook can check its lifetime.
fn reserve_pool(
    address: IpAddr,
    protocol: NodePortProtocol,
    reservations: &mut PublicSockets,
) -> Result<(PortPool, Vec<Socket>)> {
    let mut pool = PortPool {
        address: super::source_policies::source_address(address),
        ports: [0; PORTS_PER_POOL],
    };
    let mut sockets = Vec::with_capacity(PORTS_PER_POOL);
    for port in &mut pool.ports {
        let socket = bind_reservation_socket(SocketAddr::new(address, 0), protocol)
            .with_context(|| format!("hold a translated NodePort {protocol} port on {address}"))?;
        let bound = socket
            .local_addr()?
            .as_socket()
            .ok_or_else(|| anyhow!("NodePort reservation has no IP address"))?;
        reservations.register_source_port(bound, protocol, &socket)?;
        *port = bound.port().to_be();
        sockets.push(socket);
    }

    Ok((pool, sockets))
}
