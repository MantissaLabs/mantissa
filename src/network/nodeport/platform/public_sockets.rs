use super::source_policies::SourcePolicies;
use super::{NodePortProtocol, NodePortPublications, NodePortPublishedMapping, NodePortSelector};
use crate::network::nodeport::socket_key::NodePortSocketKey;
use anyhow::{Context, Result, anyhow};
use aya::Ebpf;
use aya::Pod;
use aya::maps::{MapData, SockHash};
use socket2::{Domain, SockFilter, Socket, Type};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::AsFd;
use uuid::Uuid;

// The shared key has only integer fields and has no implicit padding.
unsafe impl Pod for NodePortSocketKey {}

pub(super) const SOCKET_MAP_NAME: &str = "NODEPORT_SOCKS";
const BPF_NOEXIST: u64 = 1;

/// Holds the public binds so both packet hooks can verify that the publisher owns the socket.
/// The socket map lets the packet hooks verify a bind even if a previous attachment survives.
pub(super) struct PublicSockets {
    map: SockHash<MapData, NodePortSocketKey>,
    by_network: HashMap<Uuid, HashMap<NodePortSocketKey, Socket>>,
}

/// Keeps new binds alive during map programming. An aborted sync closes these sockets.
pub(super) struct SocketUpdate {
    staged: HashMap<NodePortSocketKey, Socket>,
}

impl SocketUpdate {
    /// A failed withdrawal can leave a source rule behind. Clear it before applying
    /// the selected manifest to a newly bound socket.
    pub(super) fn clear_source_rules(&self, source_policies: &mut SourcePolicies) -> Result<()> {
        for key in self.staged.keys() {
            source_policies.clear(*key)?;
        }
        Ok(())
    }
}

impl PublicSockets {
    /// Take the socket map shared by the attachment's request and reply hooks.
    pub(super) fn open(ingress: &mut Ebpf) -> Result<Self> {
        let map = ingress
            .take_map(SOCKET_MAP_NAME)
            .ok_or_else(|| anyhow!("missing NodePort public socket map"))?;
        Ok(Self {
            map: map.try_into().context("open NodePort public socket map")?,
            by_network: HashMap::new(),
        })
    }

    /// After the last socket closes, the old packet hooks can no longer admit traffic.
    pub(super) fn is_empty(&self) -> bool {
        self.by_network.values().all(HashMap::is_empty)
    }

    /// Keep each successful bind and record the reason for omitting each failed socket.
    pub(super) fn stage(
        &self,
        network_id: Uuid,
        desired: &mut HashMap<NodePortSelector, NodePortPublishedMapping>,
        publications: &mut NodePortPublications,
    ) -> SocketUpdate {
        let mut staged = HashMap::new();
        let current = self.by_network.get(&network_id);

        desired.retain(|selector, mapping| {
            let key = socket_key(*selector, mapping.node_ip);
            if current.is_some_and(|sockets| sockets.contains_key(&key)) {
                return true;
            }

            let address = SocketAddr::new(mapping.node_ip, selector.port);
            match bind_reservation_socket(address, selector.protocol) {
                Ok(socket) => {
                    staged.insert(key, socket);
                    true
                }
                Err(err) => {
                    publications.insert(
                        *selector,
                        Err(format!(
                            "reserve NodePort {} socket {address}: {err:#}",
                            selector.protocol,
                        )),
                    );
                    false
                }
            }
        });

        SocketUpdate { staged }
    }

    /// Let the packet hooks use a new socket once its selector and backend table are ready.
    pub(super) fn register(
        &mut self,
        update: &SocketUpdate,
        selector: NodePortSelector,
        address: IpAddr,
    ) -> Result<()> {
        let key = socket_key(selector, address);
        if let Some(socket) = update.staged.get(&key) {
            self.map
                .insert(key, socket.as_fd(), BPF_NOEXIST)
                .context("register reservation with NodePort ingress")?;
        }
        Ok(())
    }

    /// Both packet hooks check this reservation. Closing it withdraws a live socket even
    /// when a map error prevents the publisher from removing its source rule.
    pub(super) fn release(
        &mut self,
        network_id: Uuid,
        selector: NodePortSelector,
        address: IpAddr,
    ) -> bool {
        self.by_network
            .get_mut(&network_id)
            .and_then(|sockets| sockets.remove(&socket_key(selector, address)))
            .is_some()
    }

    /// Keep the sockets for installed selectors and release the rest after withdrawal.
    pub(super) fn commit(
        &mut self,
        network_id: Uuid,
        desired: &HashMap<NodePortSelector, NodePortPublishedMapping>,
        update: SocketUpdate,
    ) {
        if desired.is_empty() {
            self.by_network.remove(&network_id);
            return;
        }

        let keys: HashSet<_> = desired
            .iter()
            .map(|(selector, mapping)| socket_key(*selector, mapping.node_ip))
            .collect();
        let sockets = self.by_network.entry(network_id).or_default();
        sockets.extend(update.staged);
        sockets.retain(|key, _| keys.contains(key));
    }
}

/// Match the address and wire-order transport fields read by the ingress classifier.
pub(super) fn socket_key(selector: NodePortSelector, address: IpAddr) -> NodePortSocketKey {
    let port = selector.port.to_be();
    let protocol = selector.protocol.number();
    match address {
        IpAddr::V4(address) => NodePortSocketKey::ipv4(address.octets(), port, protocol),
        IpAddr::V6(address) => NodePortSocketKey::ipv6(address.octets(), port, protocol),
    }
}

/// Bind a port exclusively on behalf of the packet hooks. A drop filter keeps the reserved
/// socket from replying itself if a packet reaches the kernel's socket layer.
pub(super) fn bind_reservation_socket(
    address: SocketAddr,
    protocol: NodePortProtocol,
) -> Result<Socket> {
    let socket_type = match protocol {
        NodePortProtocol::Tcp => Type::STREAM,
        NodePortProtocol::Udp => Type::DGRAM,
    };
    let socket = Socket::new(Domain::for_address(address), socket_type, None)
        .context("open the reservation socket")?;
    if address.is_ipv6() {
        socket
            .set_only_v6(true)
            .context("limit the socket to IPv6")?;
    }

    // A socket filter returning zero discards each packet, including TCP handshake packets.
    socket
        .attach_filter(&[SockFilter::new(libc::BPF_RET as u16, 0, 0, 0)])
        .context("silence the reservation socket")?;
    socket.bind(&address.into()).context("bind exclusively")?;

    if protocol == NodePortProtocol::Tcp {
        // Linux admits only listening TCP sockets into a BPF socket map.
        socket.listen(1).context("prepare the TCP reservation")?;
    }
    Ok(socket)
}
