use super::{
    CLIENT_IP, PUBLIC_IP, connect_external_client, ingress_endpoints, isolate_publisher,
    start_ipv4_publisher,
};
use crate::common;
use crate::common::convergence::wait_until;
use crate::common::privileged_networking::{
    create_privileged_network, delete_privileged_network, privileged_test_network,
    privileged_test_subnet, run_isolated_privileged_test,
};
use crate::{
    privileged_nodeport_artifact_dir, privileged_nodeport_overlay_task_template,
    remove_service_via_rpc,
};
use anyhow::Context;
use mantissa::network::types::{NetworkAttachmentState, NetworkStatus};
use mantissa::runtime::oci::docker::DockerRuntimeBackend;
use mantissa::runtime::types::RuntimeBackend;
use mantissa::server::headless::HeadlessNode;
use mantissa::services::types::{
    ServicePortProtocol, ServiceReadinessProbe, ServiceReadinessProbeKind, TaskTemplateSpecValue,
};
use nlink::netlink::namespace::Netns;
use std::collections::BTreeSet;
use std::future::ready;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::timeout;
use uuid::Uuid;

const TEST_CHILD: &str = "MANTISSA_NODEPORT_CAPACITY_TEST_CHILD";
const HELD_PORTS_PER_BACKEND: usize = 64;
const BACKEND_PORT: u16 = 8080;
const PUBLIC_PORTS: [u16; 2] = [18086, 18087];
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SETUP_TIMEOUT: Duration = Duration::from_secs(60);

struct EchoBackend {
    public_address: SocketAddr,
    ip: Ipv4Addr,
}

// Establish the limit for a service backed by one workload.
local_test!(nodeport_baseline_limits_one_backend, {
    run_capacity_case(
        "forwarding::capacity::nodeport_baseline_limits_one_backend",
        "nodeport-one-backend",
        &PUBLIC_PORTS[..1],
    )
    .await;
});

// Different backend addresses can each use every held port, even on the same target port.
local_test!(nodeport_reuses_ports_across_backends, {
    run_capacity_case(
        "forwarding::capacity::nodeport_reuses_ports_across_backends",
        "nodeport-two-backends",
        &PUBLIC_PORTS,
    )
    .await;
});

/// Give each case its own publisher so retired ports from one case cannot affect
/// the other. Use distinct public ports to direct traffic to the chosen backend.
async fn run_capacity_case(test_name: &str, name: &str, public_ports: &[u16]) {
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
    let (_config, node) = start_ipv4_publisher(&artifacts, |_| {}).await;
    let network = create_privileged_network(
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

    assert_tcp_capacity(&node, &client, &backends).await;
    assert_udp_capacity(&node, &client, &backends).await;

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

/// Fill each backend's ports with live TCP streams and keep exchanging data while
/// the next client waits for a port.
async fn assert_tcp_capacity(node: &HeadlessNode, client: &Netns, backends: &[EchoBackend]) {
    let capacity = HELD_PORTS_PER_BACKEND * backends.len();
    let mut streams = Vec::new();
    for index in 0..capacity {
        let backend = &backends[index % backends.len()];
        let socket = bind_tcp_client(client).expect("bind a TCP client in the external namespace");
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

    let failures_before = allocation_failures(node).await;
    let backend = backends
        .last()
        .expect("the case publishes at least one backend");
    let extra = bind_tcp_client(client).expect("bind a TCP client after filling the held ports");
    assert!(
        timeout(IO_TIMEOUT, extra.connect(backend.public_address))
            .await
            .is_err(),
        "the next TCP client should time out with {capacity} live streams across {} backend(s)",
        backends.len()
    );
    assert!(
        allocation_failures(node).await > failures_before,
        "NodePort should count the TCP timeout as a failed translated port allocation"
    );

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

/// Bind the socket before connecting so its packets enter the publisher's external interface.
fn bind_tcp_client(client: &Netns) -> anyhow::Result<TcpSocket> {
    Ok(client.run(|| -> io::Result<_> {
        let socket = TcpSocket::new_v4()?;
        socket.bind((CLIENT_IP, 0).into())?;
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

/// Fill each backend's ports with UDP peers. Verify their replies after a new peer
/// finds all the ports in use.
async fn assert_udp_capacity(node: &HeadlessNode, client: &Netns, backends: &[EchoBackend]) {
    let capacity = HELD_PORTS_PER_BACKEND * backends.len();
    let mut sockets = Vec::new();
    for index in 0..capacity {
        let backend = &backends[index % backends.len()];
        let socket = bind_udp_client(client, backend.public_address)
            .expect("bind a UDP peer in the external namespace");
        check_udp_reply(&socket, backend.ip, index + 1, "before").await;
        sockets.push(socket);
    }

    let failures_before = allocation_failures(node).await;
    let backend = backends
        .last()
        .expect("the case publishes at least one backend");
    let extra = bind_udp_client(client, backend.public_address)
        .expect("bind a UDP peer after filling the held ports");
    extra
        .send(b"UDP peer without an available port")
        .await
        .expect("send the excess datagram");
    let mut reply = [0; 256];
    assert!(
        timeout(IO_TIMEOUT, extra.recv(&mut reply)).await.is_err(),
        "the next UDP peer should time out with {capacity} active peers across {} backend(s)",
        backends.len()
    );
    assert!(
        allocation_failures(node).await > failures_before,
        "NodePort should count the UDP timeout as a failed translated port allocation"
    );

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

/// Read the ingress counter to distinguish a full translation pool from a broken reply path.
async fn allocation_failures(node: &HeadlessNode) -> u64 {
    node.controllers
        .networks
        .nodeport_manager()
        .status()
        .await
        .ingress_drop_reasons
        .expect("read the NodePort ingress drop reasons")
        .nat_insert_failures
}
