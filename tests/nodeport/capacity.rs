use super::{
    CLIENT_IP, PUBLIC_IP, connect_external_client, ingress_endpoints, isolate_publisher,
    start_ipv4_publisher,
};
use crate::common;
use crate::common::convergence::wait_until;
use crate::common::privileged_networking::{
    create_nodeport_network, delete_privileged_network, privileged_test_network,
    privileged_test_subnet, run_isolated_privileged_test,
};
use crate::{
    active_source_address, active_source_addresses, privileged_nodeport_artifact_dir,
    privileged_nodeport_overlay_task_template, remove_service_via_rpc,
};
use anyhow::Context;
use aya::Pod;
use aya::maps::{HashMap as BpfHashMap, Map, MapData};
use mantissa::network::types::{NetworkAttachmentState, NetworkStatus};
use mantissa::runtime::oci::docker::DockerRuntimeBackend;
use mantissa::runtime::types::RuntimeBackend;
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{
    ServicePortProtocol, ServiceReadinessProbe, ServiceReadinessProbeKind, TaskTemplateSpecValue,
};
use nlink::netlink::namespace::Netns;
use nlink::netlink::{Connection, Route};
use std::collections::BTreeSet;
use std::future::ready;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

#[allow(dead_code)]
#[path = "../../crates/mantissa-ebpf/src/nodeport_flow_keys.rs"]
mod flow_keys;

use flow_keys::{
    PAGE_COUNT, PORT_PAGES_MAP, PORTS_PER_PAGE, PortDestination, PortPage, PortPageKey,
};

unsafe impl Pod for PortPageKey {}
unsafe impl Pod for PortPage {}

const BPF_F_LOCK: u64 = 4;
const TEST_CHILD: &str = "MANTISSA_NODEPORT_CAPACITY_TEST_CHILD";
const INITIAL_CLIENTS_PER_BACKEND: usize = 64;
const BACKEND_PORT: u16 = 8080;
const PUBLIC_PORTS: [u16; 2] = [18086, 18087];
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SETUP_TIMEOUT: Duration = Duration::from_secs(60);
const FULL_MAP_TIMEOUT: Duration = Duration::from_millis(300);

#[derive(Clone, Copy)]
enum CapacityCase {
    Client65,
    FullMaps,
    GrowSources,
}

struct EchoBackend {
    public_address: SocketAddr,
    ip: Ipv4Addr,
}

// Client 65 must connect to the same backend while the first 64 keep working.
local_test!(nodeport_accepts_client_65_on_one_backend, {
    run_capacity_case(
        "forwarding::capacity::nodeport_accepts_client_65_on_one_backend",
        "nodeport-one-backend",
        &PUBLIC_PORTS[..1],
        CapacityCase::Client65,
    )
    .await;
});

// Both backend addresses can accept client 65 on the same target port.
local_test!(nodeport_reuses_ports_across_backends, {
    run_capacity_case(
        "forwarding::capacity::nodeport_reuses_ports_across_backends",
        "nodeport-two-backends",
        &PUBLIC_PORTS,
        CapacityCase::Client65,
    )
    .await;
});

// A full client map must reject new flows while existing TCP and UDP traffic continues.
local_test!(nodeport_full_flow_map_preserves_live_clients, {
    run_capacity_case(
        "forwarding::capacity::nodeport_full_flow_map_preserves_live_clients",
        "nodeport-full-flow-map",
        &PUBLIC_PORTS[..1],
        CapacityCase::FullMaps,
    )
    .await;
});

// A busy backend gets a spare before all ports on its first address are used.
local_test!(nodeport_adds_an_address_before_ports_run_out, {
    run_capacity_case(
        "forwarding::capacity::nodeport_adds_an_address_before_ports_run_out",
        "nodeport-grow-sources",
        &PUBLIC_PORTS[..1],
        CapacityCase::GrowSources,
    )
    .await;
});

/// Give each case its own publisher so retired ports from one case cannot affect
/// the other. Use distinct public ports to direct traffic to the chosen backend.
async fn run_capacity_case(test_name: &str, name: &str, public_ports: &[u16], case: CapacityCase) {
    let Some(artifacts) = privileged_nodeport_artifact_dir() else {
        return;
    };
    if std::env::var_os(TEST_CHILD).is_none() {
        run_isolated_privileged_test(test_name, TEST_CHILD);
        return;
    }

    isolate_publisher().await.expect("isolate the publisher");
    let client = connect_external_client()
        .await
        .expect("attach the external client namespace");
    let (_config, node) = start_ipv4_publisher(&artifacts, |config| {
        if matches!(case, CapacityCase::FullMaps) {
            config.flow_capacity = Some(2);
        }
    })
    .await;
    let network = create_nodeport_network(
        &node,
        privileged_test_network(
            name,
            "NodePort live connection capacity test",
            &privileged_test_subnet(),
            1450,
            Vec::new(),
        ),
        NetworkStatus::Ready,
    )
    .await;
    let templates = public_ports
        .iter()
        .map(|&port| echo_template(network.id, port))
        .collect();
    let service_id = node
        .controllers
        .services
        .submit_deployment(Uuid::new_v4(), name, name, templates)
        .await
        .expect("deploy the capacity test backends");

    let mut servers = JoinSet::new();
    let backends = start_echo_servers(&node, network.id, public_ports, &mut servers).await;
    let backend_ips: BTreeSet<_> = backends.iter().map(|backend| backend.ip).collect();
    assert_eq!(
        backend_ips.len(),
        public_ports.len(),
        "each public port should reach a different backend IP"
    );
    let ready = wait_until(SETUP_TIMEOUT, Duration::from_millis(100), || async {
        let endpoints = ingress_endpoints(&node, service_id, true)
            .await
            .expect("read the ready capacity test endpoints");
        endpoints.len() == 2 * backends.len()
    })
    .await;
    if !ready {
        let endpoints = ingress_endpoints(&node, service_id, false)
            .await
            .expect("read the capacity test endpoints and their errors");
        let status = node.controllers.networks.nodeport_manager().status().await;
        panic!(
            "{name}: both TCP and UDP must be ready on every published port. Endpoints {endpoints:?}. NodePort status {status:?}"
        );
    }

    match case {
        CapacityCase::Client65 => {
            assert_tcp_capacity(&node, &client, &backends).await;
            assert_udp_capacity(&client, &backends).await;
        }
        CapacityCase::FullMaps => assert_full_flow_map(&node, &client, &backends[0]).await,
        CapacityCase::GrowSources => {
            assert_source_growth(&node, network.id, &client, &backends[0]).await;
        }
    }

    servers.shutdown().await;
    remove_service_via_rpc(&node.clients.cluster.services, service_id).await;
    delete_privileged_network(&node, network.id).await;
}

/// Start an idle container to give the Rust echo servers a real workload network
/// attachment. The TCP probe keeps the public socket pending until the server binds.
fn echo_template(network_id: Uuid, public_port: u16) -> TaskTemplateSpecValue {
    TaskTemplateSpecValue {
        readiness: Some(ServiceReadinessProbe {
            kind: ServiceReadinessProbeKind::Tcp,
            port: BACKEND_PORT,
            path: None,
            interval_ms: 200,
            timeout_ms: 500,
            failure_threshold: 1,
        }),
        public_port: Some(public_port),
        public_protocol: Some(ServicePortProtocol::TcpUdp),
        public_source_cidrs: vec![format!("{CLIENT_IP}/32")],
        ..privileged_nodeport_overlay_task_template(
            network_id,
            &format!("echo-{public_port}"),
            "busybox:1.36",
            vec!["sleep".to_string(), "600".to_string()],
        )
    }
}

/// Bind listeners inside the workloads' network namespaces. The ordinary overlay
/// and NodePort hooks then handle both directions of each test exchange.
async fn start_echo_servers(
    node: &HeadlessNode,
    network_id: Uuid,
    public_ports: &[u16],
    servers: &mut JoinSet<io::Result<()>>,
) -> Vec<EchoBackend> {
    let mut attachments = Vec::new();
    assert!(
        wait_until(SETUP_TIMEOUT, Duration::from_millis(100), || {
            attachments = node
                .registries
                .networks
                .list_attachments(Some(network_id))
                .expect("read the test workload attachments");
            ready(
                attachments.len() == public_ports.len()
                    && attachments
                        .iter()
                        .all(|attachment| attachment.state == NetworkAttachmentState::Ready),
            )
        })
        .await,
        "every backend needs an overlay attachment before its echo servers can bind"
    );

    let docker = DockerRuntimeBackend::register()
        .await
        .expect("connect to the runtime that started the echo workloads");
    let mut backends = Vec::new();
    for &public_port in public_ports {
        let template_name = format!("echo-{public_port}");
        let attachment = attachments
            .iter()
            .find(|attachment| attachment.template_name.as_deref() == Some(template_name.as_str()))
            .expect("find the attachment for this public port's backend");
        let ip: Ipv4Addr = attachment
            .assigned_ip
            .as_deref()
            .expect("read the attached backend's address")
            .parse()
            .expect("parse the backend's IPv4 address");
        let instance = docker
            .inspect_instance(&attachment.instance_id)
            .await
            .expect("inspect the backend container");
        let pid = u32::try_from(
            instance
                .state
                .pid
                .expect("read the running container's PID"),
        )
        .expect("convert the container PID");
        let namespace = Netns::from_pid(pid).expect("open the backend network namespace");
        let (listener, socket) = namespace
            .run(|| -> io::Result<_> {
                let listener = std::net::TcpListener::bind((ip, BACKEND_PORT))?;
                let socket = std::net::UdpSocket::bind((ip, BACKEND_PORT))?;
                listener.set_nonblocking(true)?;
                socket.set_nonblocking(true)?;
                Ok((listener, socket))
            })
            .expect("enter the backend network namespace")
            .expect("bind both echo listeners on the backend address");

        servers.spawn(serve_tcp(
            TcpListener::from_std(listener).expect("poll TCP accepts"),
            ip,
        ));
        servers.spawn(serve_udp(
            UdpSocket::from_std(socket).expect("poll UDP datagrams"),
            ip,
        ));
        backends.push(EchoBackend {
            public_address: (PUBLIC_IP, public_port).into(),
            ip,
        });
    }

    backends
}

/// Serve connections concurrently so earlier clients can remain open while new
/// clients connect. Dropping the listener task also stops its client tasks.
async fn serve_tcp(listener: TcpListener, ip: Ipv4Addr) -> io::Result<()> {
    let mut clients = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                clients.spawn(echo_tcp(stream, ip));
            }
            Some(result) = clients.join_next() => {
                result??;
            }
        }
    }
}

/// Echo complete lines so requests and replies can be checked on the same open TCP stream.
async fn echo_tcp(stream: TcpStream, ip: Ipv4Addr) -> io::Result<()> {
    let mut stream = BufReader::new(stream);
    let mut request = String::new();
    while stream.read_line(&mut request).await? != 0 {
        let reply = format!("{ip} {request}");
        stream.get_mut().write_all(reply.as_bytes()).await?;
        request.clear();
    }
    Ok(())
}

/// Echo to each UDP peer from the same listener so many clients can stay active together.
async fn serve_udp(socket: UdpSocket, ip: Ipv4Addr) -> io::Result<()> {
    let mut request = [0; 256];
    loop {
        let (length, peer) = socket.recv_from(&mut request).await?;
        let mut reply = format!("{ip} ").into_bytes();
        reply.extend_from_slice(&request[..length]);
        socket.send_to(&reply, peer).await?;
    }
}

/// Keep 64 live streams on each backend, then open a 65th and check them all again.
async fn assert_tcp_capacity(node: &HeadlessNode, client: &Netns, backends: &[EchoBackend]) {
    let initial_clients = INITIAL_CLIENTS_PER_BACKEND * backends.len();
    let mut streams = Vec::new();
    for index in 0..initial_clients + backends.len() {
        let backend = &backends[index % backends.len()];
        let socket =
            bind_tcp_client(client, 0).expect("bind a TCP client in the external namespace");
        let connection = timeout(IO_TIMEOUT, socket.connect(backend.public_address)).await;
        let stream = match connection {
            Ok(Ok(stream)) => stream,
            failed => {
                let status = node.controllers.networks.nodeport_manager().status().await;
                panic!(
                    "TCP client {} should connect to {} at {}. Connection {failed:?}. NodePort status {status:?}",
                    index + 1,
                    backend.ip,
                    backend.public_address
                );
            }
        };
        let mut stream = BufReader::new(stream);
        check_tcp_reply(&mut stream, backend.ip, index + 1, "before").await;
        streams.push(stream);
    }

    for (index, stream) in streams.iter_mut().enumerate() {
        check_tcp_reply(
            stream,
            backends[index % backends.len()].ip,
            index + 1,
            "after",
        )
        .await;
    }
}

/// Fill the shared client map with one TCP stream and one UDP peer. A new
/// client in either protocol must fail without interrupting those exchanges.
async fn assert_full_flow_map(node: &HeadlessNode, client: &Netns, backend: &EchoBackend) {
    let first_tcp = bind_tcp_client(client, 0).expect("bind the first TCP client");
    let stream = timeout(IO_TIMEOUT, first_tcp.connect(backend.public_address))
        .await
        .expect("the first TCP connection should complete")
        .expect("connect the first TCP client");
    let mut stream = BufReader::new(stream);
    let first_udp =
        bind_udp_client(client, backend.public_address).expect("bind the first UDP peer");

    check_tcp_reply(&mut stream, backend.ip, 1, "before the map fills").await;
    check_udp_reply(&first_udp, backend.ip, 1, "before the map fills").await;

    let next_tcp = bind_tcp_client(client, 0).expect("bind another TCP client");
    assert!(
        timeout(FULL_MAP_TIMEOUT, next_tcp.connect(backend.public_address))
            .await
            .is_err(),
        "the full client map should prevent a new TCP connection"
    );

    let next_udp = bind_udp_client(client, backend.public_address).expect("bind another UDP peer");
    next_udp
        .send(b"new UDP peer")
        .await
        .expect("send a UDP datagram");
    let mut reply = [0; 128];
    assert!(
        timeout(FULL_MAP_TIMEOUT, next_udp.recv(&mut reply))
            .await
            .is_err(),
        "the full client map should prevent a new UDP exchange"
    );

    let status = node.controllers.networks.nodeport_manager().status().await;
    let flows = status
        .flow_diagnostics
        .expect("read NodePort flow diagnostics");
    assert_eq!(
        flows.ipv4_flow_pairs, 2,
        "both original flows should remain active"
    );
    assert_eq!(
        flows.flow_creates, 2,
        "neither rejected client should create a flow"
    );
    assert!(
        flows.flow_map_insert_failures >= 2,
        "each new client should reach the admission limit"
    );

    check_tcp_reply(&mut stream, backend.ip, 1, "after the rejection").await;
    check_udp_reply(&first_udp, backend.ip, 1, "after the rejection").await;
}

/// Create real traffic on both sides of growth. Fill bitmap pages directly to
/// reach the growth threshold without opening tens of thousands of sockets.
async fn assert_source_growth(
    node: &HeadlessNode,
    network: Uuid,
    client: &Netns,
    backend: &EchoBackend,
) {
    let primary = active_source_address(node, network)
        .await
        .expect("read the first private source address");
    let IpAddr::V4(primary) = primary else {
        panic!("this overlay must have an IPv4 source address");
    };
    let socket = bind_tcp_client(client, 0).expect("bind the established client");
    let stream = timeout(IO_TIMEOUT, socket.connect(backend.public_address))
        .await
        .expect("the first TCP connection should complete")
        .expect("connect the first TCP client");
    let mut established = BufReader::new(stream);
    check_tcp_reply(&mut established, backend.ip, 1, "before growth").await;

    let mut pages = PortPagesFixture::open(network, primary, backend.ip)
        .await
        .expect("open the first source address's TCP port pages");
    let busy_pages = PAGE_COUNT * 3 / 4 + 1;
    pages
        .fill(0..busy_pages)
        .expect("reserve just over three quarters of the first address");

    // Port 20,000 belongs to a filled page. The SYN signals pressure and
    // should still connect through one of the free pages on the first address.
    let socket =
        bind_tcp_client(client, 20_000).expect("bind a client whose preferred port is busy");
    let stream = timeout(IO_TIMEOUT, socket.connect(backend.public_address))
        .await
        .expect("the connection should complete while the first address has space")
        .expect("connect the client that signals pressure");
    let mut pressure_client = BufReader::new(stream);
    check_tcp_reply(
        &mut pressure_client,
        backend.ip,
        2,
        "while the address is busy",
    )
    .await;

    let grew = wait_until(SETUP_TIMEOUT, Duration::from_millis(100), || async {
        let addresses = active_source_addresses(node, network)
            .await
            .expect("inspect the active private source addresses");
        addresses.len() >= 2
    })
    .await;
    assert!(
        grew,
        "NodePort should activate a spare before the first address runs out of ports"
    );

    let addresses = active_source_addresses(node, network)
        .await
        .expect("read both installed source addresses");
    assert_eq!(
        addresses.len(),
        2,
        "one active spare should cover this backend's demand"
    );
    assert_eq!(
        addresses[0],
        IpAddr::V4(primary),
        "growth should keep the original address"
    );
    assert_ne!(
        addresses[1], addresses[0],
        "the second address should provide an independent port range"
    );

    // A client can now connect even with every port on the first address
    // reserved. The two open connections must still receive their own payloads.
    pages
        .fill(busy_pages..PAGE_COUNT)
        .expect("reserve the rest of the original address");
    let socket = bind_tcp_client(client, 0).expect("bind a client for the spare address");
    let stream = timeout(IO_TIMEOUT, socket.connect(backend.public_address))
        .await
        .expect("the spare should accept another TCP connection")
        .expect("connect through the second private source address");
    let mut newcomer = BufReader::new(stream);

    check_tcp_reply(&mut established, backend.ip, 1, "after growth").await;
    check_tcp_reply(&mut pressure_client, backend.ip, 2, "after growth").await;
    check_tcp_reply(&mut newcomer, backend.ip, 3, "on the spare address").await;
}

/// Represent ports that are already reserved for this backend on the first source address.
struct PortPagesFixture {
    pages: BpfHashMap<MapData, PortPageKey, PortPage>,
    destination: PortDestination,
    source_ip: [u8; 16],
}

impl PortPagesFixture {
    /// Open ingress's bitmap for the same destination tuple that the TCP client will use.
    async fn open(network: Uuid, source: Ipv4Addr, backend: Ipv4Addr) -> anyhow::Result<Self> {
        let interface = mantissa::network::snat::bridge_interface(network);
        let link = Connection::<Route>::new()?
            .get_link_by_name(&interface)
            .await?
            .with_context(|| format!("find the test interface {interface}"))?;
        let mut source_ip = [0; 16];
        source_ip[..4].copy_from_slice(&source.octets());
        let mut backend_ip = [0; 16];
        backend_ip[..4].copy_from_slice(&backend.octets());
        let destination = PortDestination {
            backend_ip,
            overlay_ifindex: link.ifindex(),
            target_port: BACKEND_PORT.to_be(),
            protocol: libc::IPPROTO_TCP as u8,
            family: 4,
        };

        let pages = MapData::from_pin(format!("/sys/fs/bpf/mantissa/nodeport/{PORT_PAGES_MAP}"))?;
        let pages = BpfHashMap::try_from(Map::HashMap(pages))?;
        Ok(Self {
            pages,
            destination,
            source_ip,
        })
    }

    /// Simulate ports held by established or retired connections on the given pages.
    fn fill(&mut self, range: std::ops::Range<u32>) -> anyhow::Result<()> {
        let full = PortPage {
            lock: 0,
            occupied_count: PORTS_PER_PAGE,
            full_words: u16::MAX,
            occupied: [u64::MAX; flow_keys::WORDS_PER_PAGE],
        };
        for page in range {
            let key = PortPageKey {
                destination: self.destination,
                source_ip: self.source_ip,
                page,
            };
            self.pages.insert(key, full, BPF_F_LOCK)?;
        }

        Ok(())
    }
}

/// Bind the socket before connecting so its packets enter the publisher's external interface.
fn bind_tcp_client(client: &Netns, port: u16) -> anyhow::Result<TcpSocket> {
    Ok(client.run(|| -> io::Result<_> {
        let socket = TcpSocket::new_v4()?;
        socket.bind((CLIENT_IP, port).into())?;
        Ok(socket)
    })??)
}

/// Match each TCP reply to the client, exchange and selected backend.
async fn check_tcp_reply(
    stream: &mut BufReader<TcpStream>,
    backend_ip: Ipv4Addr,
    client_number: usize,
    phase: &str,
) {
    let request = format!("TCP client {client_number} {phase}\n");
    let mut reply = String::new();
    timeout(IO_TIMEOUT, async {
        stream.get_mut().write_all(request.as_bytes()).await?;
        stream.read_line(&mut reply).await
    })
    .await
    .unwrap_or_else(|_| panic!("TCP client {client_number} should receive its {phase} reply"))
    .expect("exchange an echo over the open TCP stream");

    assert_eq!(
        reply,
        format!("{backend_ip} {request}"),
        "TCP client {client_number} should get its own {phase} payload from {backend_ip}"
    );
}

/// Keep UDP peers active while opening client 65 on each backend. Verify every reply.
async fn assert_udp_capacity(client: &Netns, backends: &[EchoBackend]) {
    let initial_clients = INITIAL_CLIENTS_PER_BACKEND * backends.len();
    let mut sockets = Vec::new();
    for index in 0..initial_clients + backends.len() {
        let backend = &backends[index % backends.len()];
        let socket = bind_udp_client(client, backend.public_address)
            .expect("bind a UDP peer in the external namespace");
        check_udp_reply(&socket, backend.ip, index + 1, "before").await;
        sockets.push(socket);
    }

    for (index, socket) in sockets.iter().enumerate() {
        check_udp_reply(
            socket,
            backends[index % backends.len()].ip,
            index + 1,
            "after",
        )
        .await;
    }
}

/// Bind one external UDP peer and accept replies only from its published address.
fn bind_udp_client(client: &Netns, target: SocketAddr) -> anyhow::Result<UdpSocket> {
    let socket = client.run(|| -> io::Result<_> {
        let socket = std::net::UdpSocket::bind((CLIENT_IP, 0))?;
        socket.connect(target)?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    })??;
    UdpSocket::from_std(socket).context("poll the UDP client socket")
}

/// Match each UDP reply to the peer, exchange and selected backend.
async fn check_udp_reply(socket: &UdpSocket, backend_ip: Ipv4Addr, peer: usize, phase: &str) {
    let request = format!("UDP peer {peer} {phase}");
    let mut reply = [0; 256];
    let length = timeout(IO_TIMEOUT, async {
        socket.send(request.as_bytes()).await?;
        socket.recv(&mut reply).await
    })
    .await
    .unwrap_or_else(|_| panic!("UDP peer {peer} should receive its {phase} reply"))
    .expect("exchange a UDP echo with the backend");

    assert_eq!(
        &reply[..length],
        format!("{backend_ip} {request}").as_bytes(),
        "UDP peer {peer} should get its own {phase} payload from {backend_ip}"
    );
}
